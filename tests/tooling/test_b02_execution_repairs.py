"""Reproduce preserved P2 findings through actual pure analyzer/main code."""
import argparse
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT
sys.path.insert(0, str(SOURCE / "tests/tooling"))
sys.path.insert(0, str(SOURCE / "benchmarks"))
import test_b02_execution_analysis as fixture


def evidence():
    return fixture.evidence()


class ProvenanceFinding(unittest.TestCase):
    analyze = fixture.Analysis.analyze
    def test_each_declared_source_hash_is_bound(self):
        self.assertEqual(self.analyze(evidence())["status"], "PASS")
        for field in ("observer_source_sha256", "driver_source_sha256", "cgroup_source_sha256", "lifecycle_source_sha256"):
            with self.subTest(field=field):
                data = evidence()
                data["execution-population.json"][field] = "b" * 64
                self.assertEqual(self.analyze(data)["status"], "FAIL")

    def test_build_source_cannot_differ_from_environment(self):
        data = evidence()
        data["environment.json"]["build"]["source_sha256"] = "b" * 64
        self.assertEqual(self.analyze(data)["status"], "FAIL")

    def test_consistently_relabelled_build_still_needs_captured_source(self):
        from execution_provenance import encode
        data = evidence()
        environment, proof = data["environment.json"], data["execution-population.json"]
        environment["build"]["source_sha256"] = "b" * 64
        raw = encode(environment["build"])
        data["execution-provenance/build-record.json"] = raw
        proof["build_record_sha256"] = hashlib.sha256(raw).hexdigest()
        environment["environment_id"] = hashlib.sha256(encode({key: value for key, value in environment.items()
                                                               if key != "environment_id"})).hexdigest()
        proof["environment_id"] = environment["environment_id"]
        self.assertEqual(self.analyze(data)["status"], "FAIL")

    def test_retained_capture_logs_and_source_bytes_are_not_declarations(self):
        for path in ("execution-provenance/build-stdout.bin", "execution-provenance/source.json"):
            with self.subTest(path=path):
                data = evidence()
                data[path] += b"changed"
                self.assertEqual(self.analyze(data)["status"], "FAIL")

    def test_rehashed_capture_with_wrong_command_or_changed_source_fails(self):
        from execution_provenance import encode
        for field, value in (("command", ["other"]), ("source_sha256_after", "b" * 64)):
            with self.subTest(field=field):
                data = evidence()
                captured = json.loads(data["execution-provenance/build-capture.json"])
                captured[field] = value
                raw = encode(captured)
                data["execution-provenance/build-capture.json"] = raw
                build, proof = data["environment.json"]["build"], data["execution-population.json"]
                build["capture_manifest_sha256"] = proof["build_capture_manifest_sha256"] = hashlib.sha256(raw).hexdigest()
                data["execution-provenance/build-record.json"] = encode(build)
                proof["build_record_sha256"] = hashlib.sha256(encode(build)).hexdigest()
                environment = data["environment.json"]
                proof["environment_id"] = environment["environment_id"] = hashlib.sha256(
                    encode({key: item for key, item in environment.items() if key != "environment_id"})).hexdigest()
                self.assertEqual(self.analyze(data)["status"], "FAIL")


class FinalizerModel:
    def __init__(self, initial_bytes=100, available_inodes=100000, fail_write=None, analysis_status="PASS"):
        self.bytes = initial_bytes
        self.inodes = 10
        self.available_inodes = available_inodes
        self.writes = []
        self.accounts = []
        self.fail_write, self.analysis_status = fail_write, analysis_status

    def run(self):
        model = self

        class Work:
            def exists(self):
                return True

            def __truediv__(self, name):
                return name

        def require(ok, message):
            if not ok:
                raise ValueError(message)

        def encode(value):
            return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

        def write(path, raw):
            model.bytes += len(raw)
            model.inodes += 1
            model.available_inodes -= 1
            model.writes.append((str(path), len(raw)))
            if model.fail_write == len(model.writes):
                raise OSError("synthetic partial write")

        class Campaign:
            def __init__(self, args):
                self.args = args
                self.rows, self.active, self.failed = [], None, False
                self.environment_id, self.work = "present", Work()
                self.transform_concurrency = (1,)
                self.allocated, self.retained_inodes = 0, 0

            def preflight(self):
                pass

            def hold_smoke(self):
                pass

            def run_group(self, *args):
                pass

            def release_reserve(self):
                pass

            def account(self):
                self.allocated, self.retained_inodes = model.bytes, model.inodes
                model.accounts.append((model.bytes, model.inodes))

            def summary_data(self, error):
                return {"status": "PASS", "interrupted": error}

            def summary(self, error):
                write("summary.json", encode(self.summary_data(error)))

        fake_base = types.SimpleNamespace(
            SIZES=(16384,), MAX_EVIDENCE_BYTES=2_000_000_000,
            SHARD_HEADROOM_BYTES=256 * 1024 * 1024, SHARD_HEADROOM_INODES=16384,
            encode=encode, json_file=lambda path, value: write(path, encode(value)),
            os=types.SimpleNamespace(statvfs=lambda _: types.SimpleNamespace(f_frsize=4096)),
            n=types.SimpleNamespace(require=require, write_synthetic=write,
                                    Blocked=type("Blocked", (Exception,), {}), Failure=ValueError),
            capacity=lambda _: {"available_bytes": 8_000_000_000,
                                "available_inodes": model.available_inodes,
                                "hard_bytes": 12_000_000_000, "hard_inodes": 1_000_000})
        fake_parser = types.SimpleNamespace(add_argument=lambda *args, **kwargs: None,
                                            parse_args=lambda: argparse.Namespace(mode="smoke"))
        namespace = {"argparse": types.SimpleNamespace(ArgumentParser=lambda **kwargs: fake_parser),
                     "base": fake_base, "ExecutionCampaign": Campaign, "json": json,
                     "POPULATION": "B-02-execution-observer-v1",
                     "signal": types.SimpleNamespace(SIGTERM=15, signal=lambda *args: None),
                     "analyze_execution": types.SimpleNamespace(analyze=lambda _: {"status": model.analysis_status, "raw_rows": []})}
        helper = SOURCE / "benchmarks/execution_finalization.py"
        if helper.exists():
            spec = importlib.util.spec_from_file_location("execution_finalization", helper)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            namespace["finalize_campaign"] = module.finalize_campaign
        parsed = ast.parse((SOURCE / "benchmarks/execution_campaign.py").read_text(encoding="utf-8"))
        main = next(node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        exec(compile(ast.Module(body=[main], type_ignores=[]), "actual-campaign-main", "exec"), namespace)
        return namespace["main"]()


class FinalizationFinding(unittest.TestCase):
    def test_near_two_gigabyte_limit_refuses_final_outputs(self):
        model = FinalizerModel(initial_bytes=1_999_999_999)
        self.assertNotEqual(model.run(), 0)
        self.assertLessEqual(model.bytes, 2_000_000_000)

    def test_final_outputs_require_inode_headroom(self):
        model = FinalizerModel(available_inodes=1)
        self.assertNotEqual(model.run(), 0)
        self.assertEqual(model.writes, [])

    def test_accounting_runs_after_all_final_writes(self):
        model = FinalizerModel()
        self.assertEqual(model.run(), 0)
        self.assertEqual(model.accounts[-1], (model.bytes, model.inodes))
        self.assertEqual(len(model.writes), 3)

    def test_partial_final_write_is_accounted_and_fails(self):
        model = FinalizerModel(fail_write=2)
        self.assertNotEqual(model.run(), 0)
        self.assertEqual(model.accounts[-1], (model.bytes, model.inodes))
        self.assertEqual(len(model.writes), 2)

    def test_failed_analysis_is_retained_and_cannot_return_success(self):
        model = FinalizerModel(analysis_status="FAIL")
        self.assertNotEqual(model.run(), 0)
        self.assertEqual(len(model.writes), 3)
        self.assertEqual(model.accounts[-1], (model.bytes, model.inodes))

    def test_json_and_row_encoders_fail_before_unbounded_payloads(self):
        from execution_finalization import bounded_json, bounded_rows
        with self.assertRaises(ValueError):
            bounded_json({"value": "x" * 100}, maximum=32)
        with self.assertRaises(ValueError):
            bounded_rows([{"value": "x" * 20000}])


if __name__ == "__main__":
    unittest.main(verbosity=2)
