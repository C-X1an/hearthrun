"""Strict pure analyzer for the separate B-02 observer population.

The interval is a trusted userspace gate-send/authenticated EXIT observation.
CPU and peak are owned-cgroup counters, not guest-reported or per-process RSS.
"""
import json
import re

FEATURE = "execution-telemetry-verification"
POPULATION = "B-02-execution-observer-v1"
MAX_EVENTS = 512
MAX_TRACE_BYTES = 1024 * 1024
KINDS = ("pre_gate", "gate_send", "guest_exit", "quiescent")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def integer(value):
    return type(value) is int and 0 <= value < 2**64


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def unique_object(pairs):
    value = {}
    for key, entry in pairs:
        require(key not in value, "duplicate JSON key")
        value[key] = entry
    return value


def parse_trace(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_TRACE_BYTES and raw.endswith(b"\n"),
            "oversize or incomplete trace")
    lines = raw.splitlines()
    require(2 <= len(lines) <= MAX_EVENTS + 2 and all(0 < len(line) <= 2048 for line in lines),
            "invalid trace row count/length")
    rows = [json.loads(line, object_pairs_hook=unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON"))) for line in lines]
    require(all(type(row) is dict for row in rows), "trace row is not an object")
    return rows


def validate_session(records, *, run_id, shard, clock_identity, owner_exit):
    require(identifier(run_id) and re.fullmatch(r"shard-[0-9]{4}", shard) is not None, "invalid session identity")
    require(2 <= len(records) <= MAX_EVENTS + 2 and all(type(row) is dict for row in records), "invalid trace rows")
    header, *events, footer = records
    require(header.get("kind") == "header" and type(header.get("version")) is int and header["version"] == 1
            and header.get("run_id") == run_id and header.get("shard") == shard
            and header.get("population") == POPULATION, "wrong telemetry population/session")
    require(clock_identity.get("clock") == "CLOCK_MONOTONIC"
            and all(isinstance(clock_identity.get(key), str) and clock_identity[key]
                    and header.get(key) == clock_identity[key] for key in ("clock", "boot_id", "time_namespace")),
            "different monotonic clock identity")
    require(type(owner_exit) is dict and integer(owner_exit.get("pid")) and owner_exit["pid"] > 0
            and type(owner_exit.get("exit_code")) is int and owner_exit["exit_code"] == 0
            and type(header.get("pid")) is int and header["pid"] == owner_exit["pid"],
            "missing or unsuccessful exact supervisor exit")
    require(footer.get("kind") == "footer" and footer.get("complete") is True
            and type(footer.get("lost")) is int and footer["lost"] == 0
            and type(footer.get("events")) is int and footer["events"] == len(events)
            and type(footer.get("attempted")) is int and footer["attempted"] == len(events), "lost/incomplete trace")
    by_job = {}
    for ordinal, event in enumerate(events, 1):
        require(set(event) == {"kind", "ordinal", "job_id", "begin_ns", "end_ns", "ok", "resources", "exit_raw", "error"},
                "unexpected telemetry event fields")
        job = event["job_id"]
        require(identifier(job) and type(event["ordinal"]) is int and event["ordinal"] == ordinal,
                "invalid or missing event ordinal/job")
        require(event["ok"] is True and event["error"] is None
                and integer(event["begin_ns"]) and integer(event["end_ns"])
                and event["begin_ns"] <= event["end_ns"], "failed/missing operation bracket")
        rows = by_job.setdefault(job, [])
        require(len(rows) < 4 and event["kind"] == KINDS[len(rows)], "reordered/duplicate job event")
        if rows:
            require(rows[-1]["end_ns"] <= event["begin_ns"], "job clock order differs")
        rows.append(event)
    result = {}
    for job, events in by_job.items():
        require(len(events) == 4, "missing job event")
        before, gate, exited, after = events
        require(exited["begin_ns"] == exited["end_ns"] and exited["exit_raw"] == 0
                and type(exited["exit_raw"]) is int, "guest authenticated wait status is not successful")
        require(gate["resources"] is None and gate["exit_raw"] is None
                and exited["resources"] is None, "unexpected resource/exit fields")
        for event in (before, after):
            values = event["resources"]
            require(type(values) is dict and set(values) == {"name", "device", "inode", "cpu_usage_usec", "memory_peak_bytes"}
                    and isinstance(values["name"], str) and values["name"]
                    and all(integer(values[key]) for key in ("device", "inode", "cpu_usage_usec", "memory_peak_bytes"))
                    and values["inode"] > 0 and event["exit_raw"] is None,
                    "missing/invalid owned cgroup resource snapshot")
        first, last = before["resources"], after["resources"]
        require(all(first[key] == last[key] for key in ("name", "device", "inode")), "owned cgroup identity changed")
        instance = owner_exit.get("instance_id")
        require(identifier(instance) and last["name"] == f"hr-{instance}-{job}", "wrong exact owned leaf identity")
        require(last["cpu_usage_usec"] >= first["cpu_usage_usec"]
                and last["memory_peak_bytes"] >= first["memory_peak_bytes"], "cgroup counter decreased")
        result[job] = {"gate_begin_ns": gate["begin_ns"], "gate_end_ns": gate["end_ns"],
                       "guest_exit_observed_ns": exited["end_ns"], "quiescent_resources_end_ns": after["end_ns"],
                       "resource_before": first, "resource_after": last}
    return result


def join_samples(samples, observed, *, structural_errors):
    result, seen = [], set()
    for sample in samples:
        row = {"run_id": sample.get("run_id"), "job_id": sample.get("job_id"),
               "phase": sample.get("phase"), "population": POPULATION, "source_status": sample.get("status"),
               "source_error": sample.get("error"),
               "status": "FAIL", "error": None, "execution_observation_ns": None,
               "gate_send_bracket_ns": None, "cgroup_cpu_delta_usec": None,
               "cgroup_cpu_lifetime_usec": None, "cgroup_memory_peak_bytes": None, "raw": None}
        try:
            require(not structural_errors, "population provenance/structure failed: " + "; ".join(structural_errors))
            require(sample.get("workload") == "B-02" and sample.get("backend") == "native"
                    and sample.get("status") == "PASS" and sample.get("exit_code") == 0
                    and type(sample.get("exit_code")) is int and sample.get("exit_signal") is None
                    and sample.get("cleanup_confirmed") is True, "base useful-work sample failed or is missing")
            job = sample.get("job_id")
            require(identifier(job) and job not in seen and job in observed, "missing/duplicate sample telemetry")
            seen.add(job)
            event = observed[job]
            require(integer(sample.get("submit_ns")) and integer(sample.get("finish_ns"))
                    and sample["submit_ns"] <= event["gate_begin_ns"] <= event["gate_end_ns"]
                    <= event["guest_exit_observed_ns"] <= event["quiescent_resources_end_ns"] <= sample["finish_ns"],
                    "sample/observer clock endpoints differ")
            row.update(status="PASS", execution_observation_ns=event["guest_exit_observed_ns"] - event["gate_begin_ns"],
                       gate_send_bracket_ns=event["gate_end_ns"] - event["gate_begin_ns"],
                       cgroup_cpu_delta_usec=event["resource_after"]["cpu_usage_usec"] - event["resource_before"]["cpu_usage_usec"],
                       cgroup_cpu_lifetime_usec=event["resource_after"]["cpu_usage_usec"],
                       cgroup_memory_peak_bytes=event["resource_after"]["memory_peak_bytes"], raw=event)
        except (ValueError, KeyError, TypeError) as error:
            row["error"] = str(error)[:2048]
        result.append(row)
    return result
