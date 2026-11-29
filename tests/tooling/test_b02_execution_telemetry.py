"""Pure synthetic evidence tests: no native imports, jobs or cgroup access."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[2] / "benchmarks/execution_telemetry.py"
spec = importlib.util.spec_from_file_location("execution_telemetry", path)
telemetry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(telemetry)

JOB = "1" * 32
RUN = "2" * 32
CLOCK = {"clock": "CLOCK_MONOTONIC", "boot_id": "fixed-test-boot\n", "time_namespace": "time:[42]"}
INSTANCE = "4" * 32


def session():
    resources = {"name": f"hr-{INSTANCE}-{JOB}", "device": 1, "inode": 99,
                 "cpu_usage_usec": 50, "memory_peak_bytes": 4096}
    rows = [dict(kind="header", version=1, run_id=RUN, shard="shard-0002", pid=123,
                 population="B-02-execution-observer-v1", **CLOCK)]
    for ordinal, (kind, begin, end) in enumerate((
            ("pre_gate", 100, 110), ("gate_send", 120, 130),
            ("guest_exit", 200, 200), ("quiescent", 210, 220)), 1):
        rows.append({"kind": kind, "ordinal": ordinal, "job_id": JOB,
                     "begin_ns": begin, "end_ns": end, "ok": True,
                     "resources": copy.deepcopy(resources) if kind in {"pre_gate", "quiescent"} else None,
                     "exit_raw": 0 if kind == "guest_exit" else None, "error": None})
    rows[-1]["resources"].update(cpu_usage_usec=80, memory_peak_bytes=8192)
    rows.append({"kind": "footer", "complete": True, "events": 4, "attempted": 4, "lost": 0})
    return rows


def sample(status="PASS"):
    return {"run_id": "sample-1", "campaign_id": RUN, "shard": 2, "job_id": JOB,
            "workload": "B-02", "backend": "native", "phase": "measured", "status": status,
            "exit_code": 0, "exit_signal": None, "cleanup_confirmed": True,
            "submit_ns": 90, "finish_ns": 250, "verified_output": {"count": 1, "sum": 7, "min": 7, "max": 7}}


class Telemetry(unittest.TestCase):
    def validate(self, records=None):
        return telemetry.validate_session(records or session(), run_id=RUN, shard="shard-0002",
                                          clock_identity=CLOCK, owner_exit={"pid": 123, "exit_code": 0, "instance_id": INSTANCE})

    def test_actual_boundaries_and_cgroup_delta(self):
        rows = self.validate()
        result = telemetry.join_samples([sample()], {JOB: rows[JOB]}, structural_errors=[])
        self.assertEqual(result[0]["execution_observation_ns"], 80)
        self.assertEqual(result[0]["gate_send_bracket_ns"], 10)
        self.assertEqual(result[0]["cgroup_cpu_delta_usec"], 30)
        self.assertEqual(result[0]["cgroup_cpu_lifetime_usec"], 80)
        self.assertEqual(result[0]["cgroup_memory_peak_bytes"], 8192)

    def test_no_lost_or_incomplete_trace_is_accepted(self):
        for field, value in (("lost", 1), ("complete", False), ("events", 3)):
            rows = session()
            rows[-1][field] = value
            with self.assertRaises(ValueError):
                self.validate(rows)

    def test_fd_identity_cannot_change_between_snapshots(self):
        rows = session()
        rows[-2]["resources"]["inode"] = 100
        with self.assertRaisesRegex(ValueError, "identity"):
            self.validate(rows)

    def test_counter_decrease_missing_peak_and_snapshot_error_fail(self):
        for field, value in (("cpu_usage_usec", 49), ("memory_peak_bytes", None)):
            rows = session()
            rows[-2]["resources"][field] = value
            with self.assertRaises(ValueError):
                self.validate(rows)
        rows = session()
        rows[1].update(ok=False, error="missing memory.peak", resources=None)
        with self.assertRaises(ValueError):
            self.validate(rows)

    def test_reordered_or_duplicate_job_event_fails(self):
        rows = session()
        rows[2], rows[3] = rows[3], rows[2]
        with self.assertRaises(ValueError):
            self.validate(rows)
        rows = session()
        rows[3]["kind"] = "gate_send"
        with self.assertRaises(ValueError):
            self.validate(rows)

    def test_clock_owner_and_exit_status_are_required(self):
        for target, field, value in ((0, "boot_id", "other"), (0, "pid", 124), (3, "exit_raw", 256)):
            rows = session()
            rows[target][field] = value
            with self.assertRaises(ValueError):
                self.validate(rows)

    def test_failed_missing_and_unmatched_rows_remain_in_denominator(self):
        observed = self.validate()
        failed = sample("FAIL")
        missing = sample()
        missing.update(run_id="sample-2", job_id="3" * 32)
        result = telemetry.join_samples([failed, missing], observed, structural_errors=[])
        self.assertEqual(len(result), 2)
        self.assertEqual([row["status"] for row in result], ["FAIL", "FAIL"])
        self.assertTrue(all(row["execution_observation_ns"] is None for row in result))

    def test_same_epoch_encloses_guest_interval(self):
        observed = self.validate()
        row = sample()
        row["submit_ns"] = 125
        result = telemetry.join_samples([row], observed, structural_errors=[])
        self.assertEqual(result[0]["status"], "FAIL")
        self.assertIsNone(result[0]["cgroup_memory_peak_bytes"])

    def test_duplicate_json_and_nonfinite_values_rejected(self):
        for raw in (b'{"kind":"header","kind":"footer"}\n', b'{"value":NaN}\n'):
            with self.assertRaises(ValueError):
                telemetry.parse_trace(raw)

    def test_concurrent_jobs_keep_distinct_events_counters_and_intervals(self):
        first, second = session()[1:-1], session()[1:-1]
        other = "3" * 32
        for event in second:
            event["job_id"] = other
            if event["resources"] is not None:
                event["resources"]["name"] = f"hr-{INSTANCE}-{other}"
        second[0].update(begin_ns=135, end_ns=145)
        second[1].update(begin_ns=150, end_ns=160)
        second[2].update(begin_ns=170, end_ns=170)
        second[3].update(begin_ns=205, end_ns=207)
        events = [first[0], first[1], second[0], second[1], second[2], first[2], second[3], first[3]]
        for ordinal, event in enumerate(events, 1):
            event["ordinal"] = ordinal
        records = [session()[0], *events, {"kind": "footer", "complete": True, "lost": 0, "events": 8, "attempted": 8}]
        observed = self.validate(records)
        another = sample()
        another.update(run_id="sample-2", job_id=other)
        joined = telemetry.join_samples([sample(), another], observed, structural_errors=[])
        self.assertEqual([row["execution_observation_ns"] for row in joined], [80, 20])
        self.assertEqual([row["cgroup_cpu_delta_usec"] for row in joined], [30, 30])


if __name__ == "__main__":
    unittest.main(verbosity=2)
