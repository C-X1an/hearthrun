#!/usr/bin/env python3
"""Read-only B-02 observer analysis. Existing B-02 result validation runs first."""
import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys
import tarfile

import analyze as base
from execution_telemetry import FEATURE, POPULATION, identifier, join_samples, parse_trace, require, validate_session
from execution_provenance import validate_provenance


def feature_command(command):
    require(type(command) is list and command and all(type(part) is str for part in command)
            and "--all-features" not in command, "invalid instrumented build command")
    selected = []
    for index, part in enumerate(command):
        if part == "--features":
            require(index + 1 < len(command), "missing feature argument")
            selected.append(command[index + 1])
        elif part.startswith("--features="):
            selected.append(part.split("=", 1)[1])
    require(selected == [FEATURE], "build did not select the exact telemetry feature")


def ranks(values):
    values = sorted(values)
    return {"count": len(values), "min": min(values) if values else None, "max": max(values) if values else None,
            **{f"p{q}": values[max(0, math.ceil(q / 100 * len(values)) - 1)] if values else None for q in (50, 95, 99)}}


def metric_summary(rows, metric):
    successful = [row for row in rows if row["status"] == "PASS"]
    medians = {str(batch): statistics.median(values) for batch in sorted({row["batch"] for row in successful})
               if (values := [row[metric] for row in successful if row["batch"] == batch])}
    return {**ranks([row[metric] for row in successful]), "batch_success_medians": medians,
            "cross_batch_median_range": max(medians.values()) - min(medians.values()) if medians else None,
            "p99_warning": "exploratory below 1000 successful samples" if len(successful) < 1000 else None}


def analyze(work):
    errors = []
    try:
        original = base.analyze(work)
        require(original["status"] == "PASS", "base B-02 population/result validation failed")
    except (OSError, ValueError, KeyError, TypeError, RecursionError, tarfile.TarError, EOFError) as error:
        original = {"status": "FAIL", "error": str(error)[:2048]}
        errors.append("base population/result validation failed")
    environment = base.parse(base.read(work / "environment.json"))
    schedule = base.parse(base.read(work / "schedule.json"))
    proof = base.parse(base.read(work / "execution-population.json"))
    build = environment["build"]
    try:
        validate_provenance(environment, proof, lambda rel: base.read(work / rel))
        require(proof.get("population") == POPULATION and proof.get("feature") == FEATURE
            and proof.get("run_id") == schedule["run_id"] and identifier(schedule["run_id"])
            and proof.get("environment_id") == environment["environment_id"]
            and build.get("verification_features") == [FEATURE]
            and proof.get("build_capture_manifest_sha256") == build["capture_manifest_sha256"]
            and proof.get("supervisor_sha256") == build["binary_sha256"]["hearthrun-supervisor"]
            and proof.get("public_source_sha256") == environment["source_sha256"], "wrong instrumented population provenance")
        feature_command(build["build_command"])
        require(schedule.get("workloads") == ["B-02"] and environment.get("rust_aggregate") == build.get("rust_aggregate")
            and isinstance(environment.get("rust_aggregate"), dict), "requires legitimate Rust B-02 population")
        clock = proof["clock_identity"]
        require(clock.get("boot_id") == environment["boot_id"]
            and environment["clock"] == "clock_gettime(CLOCK_MONOTONIC)", "harness/observer clock differs")
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        errors.append(f"provenance: {str(error)[:1024]}")
    clock = proof.get("clock_identity", {})
    attempts = base.lines(base.read(work / "attempts.jsonl"))
    samples = base.lines(base.read(work / "samples.jsonl"))
    require(len({row["run_id"] for row in attempts}) == len(attempts)
            and len({row["run_id"] for row in samples}) == len(samples), "duplicate attempt/sample identity")
    by_id = {row["run_id"]: row for row in samples}
    planned = {row["run_id"]: row["planned"] for row in attempts}
    population = []
    for attempt in attempts:
        row = by_id.get(attempt["run_id"])
        if row is None:
            row = {**attempt["planned"], "status": "MISSING", "error": "intent has no terminal sample"}
            errors.append(f"missing sample: {attempt['run_id']}")
        population.append(row)
    for row in samples:
        if row["run_id"] not in planned:
            population.append(row)
            errors.append(f"unplanned sample: {row['run_id']}")
    require(population, "empty telemetry population")
    observed, trace_hashes = {}, {}
    for shard_number in sorted({row["shard"] for row in population}):
        shard = f"shard-{shard_number:04d}"
        subset = [row for row in population if row["shard"] == shard_number]
        try:
            path = work / shard / "execution-telemetry.jsonl"
            raw = base.read(path)
            records = parse_trace(raw)
            owner = base.parse(base.read(work / shard / "execution-owner.json"))
            require(owner.get("run_id") == schedule["run_id"] and owner.get("shard") == shard,
                    "owner exit belongs to another session")
            rows = validate_session(records, run_id=schedule["run_id"], shard=shard,
                                    clock_identity=clock, owner_exit=owner)
            jobs = {row.get("job_id") for row in subset}
            require(None not in jobs and len(jobs) == len(subset) and jobs == rows.keys()
                    and not observed.keys() & rows.keys(), "trace changed the per-shard denominator")
            observed.update(rows)
            trace_hashes[shard] = hashlib.sha256(raw).hexdigest()
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
            errors.append(f"{shard}: {str(error)[:1024]}")
    joined = join_samples(population, observed, structural_errors=errors)
    grouped = defaultdict(list)
    for sample, row in zip(population, joined):
        row.update(bytes=sample.get("bytes"), concurrency=sample.get("concurrency"), seed=sample.get("seed"),
                   batch=sample.get("batch"), sample_index=sample.get("sample_index"))
        grouped[(sample.get("phase"), sample.get("bytes"), sample.get("concurrency"))].append(row)
    metrics = ("execution_observation_ns", "gate_send_bracket_ns", "cgroup_cpu_delta_usec",
               "cgroup_cpu_lifetime_usec", "cgroup_memory_peak_bytes")
    return {"status": "PASS" if not errors and all(row["status"] == "PASS" for row in joined) else "FAIL",
            "population": POPULATION, "feature": FEATURE, "base_analysis": original, "structural_errors": errors,
            "samples_total": len(joined), "samples_failed": sum(row["status"] != "PASS" for row in joined),
            "trace_sha256": trace_hashes, "raw_rows": joined,
            "semantics": {"execution_observation_ns": "gate-send begin to authenticated READY-sender EXIT receipt; includes IPC, exec setup, namespace init/descendant wait and supervisor polling",
                          "cgroup_cpu_delta_usec": "pre-gate cpu.stat usage_usec to quiescent-before-removal; all owned leaf processes, includes trusted init/launcher",
                          "cgroup_cpu_lifetime_usec": "quiescent cpu.stat usage_usec, entire owned leaf lifetime",
                          "cgroup_memory_peak_bytes": "memory.peak for entire owned leaf lifetime, including trusted launcher/setup; not process max RSS"},
            "groups": [{"phase_bytes_concurrency": key, "samples_total": len(rows),
                        "samples_failed": sum(row["status"] != "PASS" for row in rows),
                        "metrics": {metric: metric_summary(rows, metric) for metric in metrics}}
                       for key, rows in sorted(grouped.items())],
            "acceptance_status": "NOT ESTABLISHED; separate instrumented population, native controls and independent review remain"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True, type=Path)
    try:
        result = analyze(parser.parse_args().work)
        print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
        return 0 if result["status"] == "PASS" else 1
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        print(json.dumps({"status": "FAIL", "error": str(error)[:2048]}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
