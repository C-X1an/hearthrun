"""Portable unit tests for security_gate.py, mutation_gate.py, and public_audit.py (no native guests)."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


security_gate = load("hearthrun_test_security_gate", "scripts/security_gate.py")
mutation_gate = load("hearthrun_test_mutation_gate", "scripts/mutation_gate.py")


def make_capture_record(stdout: bytes, stderr: bytes = b"", code: int = 0, source: str = "a" * 64, command=None):
    return {
        "run_id": "r1",
        "exit_code": code,
        "timed_out": False,
        "log_errors": [],
        "working_directory": ".",
        "command": command if command is not None else ["cmd"],
        "source_sha256_before": source,
        "source_sha256_after": source,
        "logs": {
            "stdout": {
                "path": "raw/r1.stdout",
                "sha256": hashlib.sha256(stdout).hexdigest(),
                "full_stream_sha256": hashlib.sha256(stdout).hexdigest(),
                "retained_bytes": len(stdout),
                "total_bytes": len(stdout),
                "truncated": False,
                "eof_observed": True,
            },
            "stderr": {
                "path": "raw/r1.stderr",
                "sha256": hashlib.sha256(stderr).hexdigest(),
                "full_stream_sha256": hashlib.sha256(stderr).hexdigest(),
                "retained_bytes": len(stderr),
                "total_bytes": len(stderr),
                "truncated": False,
                "eof_observed": True,
            },
        },
    }


class SecurityGateTests(unittest.TestCase):
    def test_missing_env_returns_blocked_78(self):
        env = dict(os.environ)
        for key in security_gate.ENV_BINDINGS.values():
            env.pop(key, None)
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/security_gate.py")],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 78, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "BLOCKED")
        self.assertEqual([c["id"] for c in payload["cases"]], ["policy", "network", "profiles"])
        self.assertTrue(all(c["status"] == "NOT RUN" for c in payload["cases"]))

    def test_plan_binds_exact_security_scripts(self):
        paths = {k: f"/op/{k}" for k in security_gate.ENV_BINDINGS}
        plan = security_gate.make_plan(paths, "/py", "a" * 64)
        self.assertEqual([c["id"] for c in plan], ["policy", "network", "profiles"])
        self.assertIn("tests/security/policy.py", plan[0]["command"])
        self.assertIn("tests/security/network.py", plan[1]["command"])
        self.assertIn("tests/security/profiles.py", plan[2]["command"])

    def test_assess_enforces_provenance_subcases_network_handles_and_stderr(self):
        case = {
            "id": "network",
            "criteria": ["AC-006"],
            "marker": "network_security",
            "required_cases": security_gate.REQUIRED_CASES["network"],
            "require_network_handles_closed": True,
            "command": ["cmd"],
        }
        good_lines = [
            {"case": "preflight", "status": "PASS"},
            {"case": "doctor_and_socket", "status": "PASS"},
            {"case": "controlled_listener_socket_refusals", "status": "PASS"},
            {"case": "teardown", "status": "PASS", "owned_children_reaped": True, "owned_cgroups_remaining": 0, "owned_network_handles_closed": True},
            {"case": "network_security", "status": "PASS"},
        ]
        good = ("\n".join(json.dumps(r) for r in good_lines) + "\n").encode()
        rec = make_capture_record(good)
        self.assertEqual(security_gate.assess_case(case, rec, good, b"", expected_source="a" * 64)["status"], "PASS")

        # Missing network_handles_closed fails.
        no_net_close = good.replace(b'"owned_network_handles_closed": true', b'"owned_network_handles_closed": false')
        self.assertEqual(
            security_gate.assess_case(case, make_capture_record(no_net_close), no_net_close, b"")["status"], "FAIL"
        )

        # Missing required sub-case fails.
        truncated_cases = ("\n".join(json.dumps(r) for r in good_lines[3:]) + "\n").encode()
        self.assertEqual(
            security_gate.assess_case(case, make_capture_record(truncated_cases), truncated_cases, b"")["status"], "FAIL"
        )

        # Unexpected stderr on exit 0 fails.
        self.assertEqual(
            security_gate.assess_case(case, make_capture_record(good, b"warn\n"), good, b"warn\n")["status"], "FAIL"
        )

        # Source drift fails.
        drifted = make_capture_record(good)
        drifted["source_sha256_after"] = "b" * 64
        self.assertEqual(security_gate.assess_case(case, drifted, good, b"")["status"], "FAIL")

        # Stream digest mismatch fails.
        tampered = make_capture_record(good)
        tampered["logs"]["stdout"]["sha256"] = "0" * 64
        self.assertEqual(security_gate.assess_case(case, tampered, good, b"")["status"], "FAIL")


class MutationGateTests(unittest.TestCase):
    def test_all_six_critical_mutants_match_real_source_exactly_once(self):
        self.assertEqual(
            set(mutation_gate.CRITICAL_MUTANTS),
            {"barrier", "descendant", "symlink", "terminal", "policy", "publication"},
        )
        self.assertEqual(mutation_gate.validate_catalog(ROOT), [])

    def test_apply_and_restore_roundtrip_preserves_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp)
            for spec in mutation_gate.CRITICAL_MUTANTS.values():
                for patch in spec["patches"]:
                    dst = copy / patch["file"]
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if not dst.exists():
                        dst.write_bytes((ROOT / patch["file"]).read_bytes())
            for name, spec in mutation_gate.CRITICAL_MUTANTS.items():
                originals = mutation_gate.apply_patches(copy, spec["patches"])
                for rel, raw in originals.items():
                    self.assertNotEqual((copy / rel).read_bytes(), raw, f"{name} did not change {rel}")
                mutation_gate.restore_originals(copy, originals)
                for rel, raw in originals.items():
                    self.assertEqual((copy / rel).read_bytes(), raw, f"{name} failed restore on {rel}")

    def test_evaluate_pass_fail_pass_checks_survival_and_digests(self):
        killed = mutation_gate.evaluate_pass_fail_pass(
            "symlink", 0, 101, "unsafe or over-limit synthetic artifact tree was published",
            ["unsafe or over-limit synthetic artifact tree was published"], 0,
            baseline_source="a" * 64, mutated_source="b" * 64, restored_source="a" * 64,
            baseline_binary="c" * 64, mutated_binary="d" * 64,
        )
        self.assertEqual(killed["status"], "PASS")

        survived = mutation_gate.evaluate_pass_fail_pass(
            "symlink", 0, 0, "ok", ["unsafe or over-limit synthetic artifact tree was published"], 0,
            baseline_source="a" * 64, mutated_source="b" * 64, restored_source="a" * 64,
            baseline_binary="c" * 64, mutated_binary="d" * 64,
        )
        self.assertEqual(survived["status"], "FAIL")
        self.assertIn("MUTANT SURVIVED", survived["reason"])

        stale_bin = mutation_gate.evaluate_pass_fail_pass(
            "symlink", 0, 101, "unsafe or over-limit synthetic artifact tree was published",
            ["unsafe or over-limit synthetic artifact tree was published"], 0,
            baseline_source="a" * 64, mutated_source="b" * 64, restored_source="a" * 64,
            baseline_binary="c" * 64, mutated_binary="c" * 64,
        )
        self.assertEqual(stale_bin["status"], "FAIL")
        self.assertIn("identical binary digest", stale_bin["reason"])

        same_src = mutation_gate.evaluate_pass_fail_pass(
            "symlink", 0, 101, "unsafe or over-limit synthetic artifact tree was published",
            ["unsafe or over-limit synthetic artifact tree was published"], 0,
            baseline_source="a" * 64, mutated_source="a" * 64, restored_source="a" * 64,
        )
        self.assertEqual(same_src["status"], "FAIL")

    def test_missing_env_returns_blocked_78_and_list_passes(self):
        env = dict(os.environ)
        for key in mutation_gate.ENV_BINDINGS.values():
            env.pop(key, None)
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/mutation_gate.py")],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 78, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "BLOCKED")
        listed = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/mutation_gate.py"), "--list"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertEqual(json.loads(listed.stdout)["target_validation_errors"], [])


if __name__ == "__main__":
    unittest.main()
