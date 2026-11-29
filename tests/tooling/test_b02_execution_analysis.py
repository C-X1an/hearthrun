"""Supplemental pure analyzer checks against an in-memory evidence reader.

The existing base benchmark analyzer is an assumed boundary here, not retested
or claimed passed; no filesystem, process, cgroup or clock sampling takes place.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import types
import unittest

from test_b02_execution_telemetry import CLOCK, INSTANCE, JOB, RUN, sample, session

root = Path(__file__).resolve().parents[2] / "benchmarks"
sys.path.insert(0, str(root))
fake_base = types.ModuleType("analyze")
fake_base.DIGEST = re.compile(r"[0-9a-f]{64}\Z")
fake_base.parse = json.loads
fake_base.lines = lambda raw: [json.loads(line) for line in raw.splitlines()]
fake_base.analyze = lambda _: {"status": "PASS"}
previous = sys.modules.get("analyze")
try:
    sys.modules["analyze"] = fake_base
    spec = importlib.util.spec_from_file_location("analyze_execution", root / "analyze_execution.py")
    analyzer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(analyzer)
finally:
    if previous is None:
        del sys.modules["analyze"]
    else:
        sys.modules["analyze"] = previous
H = "a" * 64


def retained_proof(data):
    from execution_provenance import FORMAT, SOURCES, encode, source_fingerprint
    bodies = {path: ("fixed synthetic source: " + path + "\n").encode() for path in SOURCES.values()}
    directories = set()
    for name in bodies:
        parts = name.split("/")
        directories.update("/".join(parts[:index]) for index in range(1, len(parts)))
    entries = [{"path": path, "kind": "directory", "mode": 0o755} for path in sorted(directories)]
    entries += [{"path": path, "kind": "file", "mode": 0o644, "size": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()} for path, raw in bodies.items()]
    fingerprint = source_fingerprint(entries)
    source = {"format": FORMAT, "entries": entries, "source_sha256": fingerprint,
              "bodies": {path: raw.hex() for path, raw in bodies.items()}}
    environment, proof = data["environment.json"], data["execution-population.json"]
    build = environment["build"]
    logs = {"stdout": b"synthetic captured build output\n", "stderr": b""}
    captured = {"schema_version": 1, "status": "PASS", "exit_code": 0, "timed_out": False, "log_errors": [],
                "command": build["build_command"], "duration_seconds": 0.001,
                "source_sha256_before": fingerprint, "source_sha256_after": fingerprint,
                "logs": {label: {"path": "raw/build." + label, "total_bytes": len(raw), "retained_bytes": len(raw),
                                  "sha256": hashlib.sha256(raw).hexdigest(), "full_stream_sha256": hashlib.sha256(raw).hexdigest(),
                                  "truncated": False, "eof_observed": True} for label, raw in logs.items()}}
    capture_raw, source_raw = encode(captured), encode(source)
    build.update(source_sha256=fingerprint, capture_manifest_sha256=hashlib.sha256(capture_raw).hexdigest())
    build_raw = encode(build)
    environment["source_sha256"] = fingerprint
    environment["environment_id"] = hashlib.sha256(encode({key: value for key, value in environment.items()
                                                           if key != "environment_id"})).hexdigest()
    proof.update(environment_id=environment["environment_id"], public_source_sha256=fingerprint,
                 build_capture_manifest_sha256=build["capture_manifest_sha256"],
                 source_evidence_sha256=hashlib.sha256(source_raw).hexdigest(),
                 build_record_sha256=hashlib.sha256(build_raw).hexdigest(),
                 **{field: hashlib.sha256(bodies[path]).hexdigest() for field, path in SOURCES.items()})
    data.update({"execution-provenance/source.json": source_raw, "execution-provenance/build-capture.json": capture_raw,
                 "execution-provenance/build-record.json": build_raw,
                 **{"execution-provenance/build-" + label + ".bin": raw for label, raw in logs.items()}})
    return data


def evidence():
    row = {**sample(), "bytes": 16384, "concurrency": 1, "seed": 0, "batch": 0, "sample_index": 30}
    build = {"verification_features": ["execution-telemetry-verification"],
             "capture_manifest_sha256": H, "binary_sha256": {"hearthrun-supervisor": H},
             "build_command": ["cargo", "build", "--locked", "--release", "--features", "execution-telemetry-verification"],
             "rust_aggregate": {"fixture_sha256": H}}
    env = {"environment_id": H, "source_sha256": H, "build": build, "rust_aggregate": build["rust_aggregate"],
           "boot_id": CLOCK["boot_id"], "clock": "clock_gettime(CLOCK_MONOTONIC)"}
    proof = {"population": "B-02-execution-observer-v1", "feature": "execution-telemetry-verification",
             "run_id": RUN, "environment_id": H, "build_capture_manifest_sha256": H,
             "supervisor_sha256": H, "public_source_sha256": H, "clock_identity": CLOCK,
             **{key: H for key in ("observer_source_sha256", "driver_source_sha256", "cgroup_source_sha256", "lifecycle_source_sha256")}}
    return retained_proof({"environment.json": env, "schedule.json": {"run_id": RUN, "workloads": ["B-02"]},
            "execution-population.json": proof, "attempts.jsonl": [{"run_id": row["run_id"], "planned": copy.deepcopy(row)}],
            "samples.jsonl": [row], "shard-0002/execution-telemetry.jsonl": session(),
            "shard-0002/execution-owner.json": {"run_id": RUN, "shard": "shard-0002", "pid": 123,
                                                "exit_code": 0, "instance_id": INSTANCE}})


class Analysis(unittest.TestCase):
    def analyze(self, data):
        def read(path):
            rel = path.relative_to(Path("/synthetic")).as_posix()
            entry = data[rel]
            if type(entry) is bytes:
                return entry
            if rel.endswith(".jsonl"):
                return b"".join(json.dumps(row).encode() + b"\n" for row in entry)
            return json.dumps(entry).encode()
        fake_base.read = read
        return analyzer.analyze(Path("/synthetic"))

    def test_valid_join_has_separate_named_metrics_and_population(self):
        result = self.analyze(evidence())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["samples_total"], 1)
        self.assertEqual(result["raw_rows"][0]["execution_observation_ns"], 80)
        self.assertNotIn("execution_only_ms", result["raw_rows"][0])
        self.assertEqual(result["groups"][0]["metrics"]["cgroup_memory_peak_bytes"]["p95"], 8192)

    def test_missing_result_still_produces_failed_row(self):
        data = evidence()
        data["samples.jsonl"] = []
        result = self.analyze(data)
        self.assertEqual((result["status"], result["samples_total"], result["samples_failed"]), ("FAIL", 1, 1))
        self.assertEqual(result["raw_rows"][0]["source_status"], "MISSING")
        self.assertIsNone(result["raw_rows"][0]["cgroup_cpu_delta_usec"])

    def test_provenance_mismatch_preserves_denominator_with_nulls(self):
        data = evidence()
        data["execution-population.json"]["supervisor_sha256"] = "b" * 64
        result = self.analyze(data)
        self.assertEqual(result["samples_total"], 1)
        self.assertEqual(result["status"], "FAIL")
        self.assertIsNone(result["raw_rows"][0]["execution_observation_ns"])

    def test_exact_owner_exit_and_clock_are_required(self):
        for name, key, value in (("shard-0002/execution-owner.json", "exit_code", -9),
                                  ("execution-population.json", "feature", "other")):
            data = evidence()
            data[name][key] = value
            result = self.analyze(data)
            self.assertEqual(result["samples_failed"], 1)

    def test_failed_useful_result_is_retained_and_excluded(self):
        data = evidence()
        data["samples.jsonl"][0].update(status="FAIL", error="wrong aggregate result")
        result = self.analyze(data)
        self.assertEqual(result["raw_rows"][0]["source_error"], "wrong aggregate result")
        self.assertEqual(result["groups"][0]["metrics"]["execution_observation_ns"]["count"], 0)

    def test_base_result_validation_failure_prevents_metrics(self):
        old = fake_base.analyze
        fake_base.analyze = lambda _: {"status": "FAIL"}
        try:
            result = self.analyze(evidence())
            self.assertEqual(result["samples_failed"], 1)
        finally:
            fake_base.analyze = old


if __name__ == "__main__":
    unittest.main(verbosity=2)
