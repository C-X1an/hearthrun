#!/usr/bin/env python3
"""Run HearthRun's locked native security suite with capture provenance and teardown checks.

Requires an already prepared non-root Linux x86-64 host with zero supplementary groups,
pre-built static fixtures, and a NEW work directory outside the source tree on an
OS-bounded noswap tmpfs. Missing prerequisites or an unsupported host return exit 78
(BLOCKED) without launching guests.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import signal
import stat
import sys
from typing import Any

sys.dont_write_bytecode = True

MAX_BINARY = 128 * 1024 * 1024
CASE_TIMEOUT = 180
SHA = re.compile(r"[0-9a-f]{64}\Z")

ENV_BINDINGS = {
    "bin_dir": "HEARTHRUN_BIN_DIR",
    "doctor": "HEARTHRUN_DOCTOR",
    "fixture": "HEARTHRUN_FIXTURE",
    "policy_fixture": "HEARTHRUN_POLICY_FIXTURE",
    "network_fixture": "HEARTHRUN_NETWORK_FIXTURE",
    "cgroup_root": "HEARTHRUN_JOBS",
    "work": "HEARTHRUN_SECURITY_WORK",
}

REQUIRED_CASES: dict[str, list[str]] = {
    "policy": [
        "preflight",
        "doctor_and_socket",
        "filesystem_environment_descriptors_and_approved_io",
        "socket_creation_default_deny",
        "invalid_operation_default_deny",
        "x32_benign_identity_query_terminated",
        "teardown",
        "policy_security",
    ],
    "network": [
        "preflight",
        "doctor_and_socket",
        "controlled_listener_socket_refusals",
        "teardown",
        "network_security",
    ],
    "profiles": [
        "preflight",
        "unknown_profile",
        "client_host_path",
        "client_mounts",
        "profile_authority_refusals",
        "approved_profile_reference_result",
        "protected_profile_source_replacement",
        "teardown",
        "profiles",
    ],
}


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"Cannot load helper: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sha256_file(path: Path) -> str:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError(f"Path must be absolute and symlink-free: {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_BINARY:
            raise ValueError(f"Expected bounded regular executable: {path}")
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > MAX_BINARY:
                raise ValueError(f"File exceeded bound while hashing: {path}")
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    raw = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write persisting summary")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON key: {key}")
        out[key] = val
    return out


def _parse_events(raw: bytes) -> list[dict[str, Any]]:
    def reject_const(val: str):
        raise ValueError(f"Nonfinite JSON number: {val}")

    rows = [
        json.loads(line, object_pairs_hook=_json_pairs, parse_constant=reject_const)
        for line in raw.decode("utf-8").splitlines()
        if line.strip()
    ]
    if not rows or len(rows) > 128 or any(not isinstance(row, dict) for row in rows):
        raise ValueError("Missing or oversized structured security output")
    return rows


def fingerprint_binaries(paths: dict[str, str]) -> dict[str, str]:
    bin_dir = Path(paths["bin_dir"])
    targets = {
        "hearthrun-supervisor": bin_dir / "hearthrun-supervisor",
        "hearthrun-launcher": bin_dir / "hearthrun-launcher",
        "hearthrun": bin_dir / "hearthrun",
        "doctor": Path(paths["doctor"]),
        "fixture": Path(paths["fixture"]),
        "policy_fixture": Path(paths["policy_fixture"]),
        "network_fixture": Path(paths["network_fixture"]),
    }
    return {label: sha256_file(path) for label, path in targets.items()}


def make_plan(paths: dict[str, str], python: str, fixture_sha256: str) -> list[dict[str, Any]]:
    work_root = Path(paths["work"])
    return [
        {
            "id": "policy",
            "criteria": ["AC-005", "AC-007", "AC-008"],
            "marker": "policy_security",
            "required_cases": REQUIRED_CASES["policy"],
            "command": [
                python,
                "-B",
                "tests/security/policy.py",
                "--case",
                "all",
                "--bin-dir",
                paths["bin_dir"],
                "--doctor",
                paths["doctor"],
                "--fixture",
                paths["policy_fixture"],
                "--cgroup-root",
                paths["cgroup_root"],
                "--work",
                str(work_root / "policy"),
            ],
            "work": str(work_root / "policy"),
        },
        {
            "id": "network",
            "criteria": ["AC-006"],
            "marker": "network_security",
            "required_cases": REQUIRED_CASES["network"],
            "require_network_handles_closed": True,
            "command": [
                python,
                "-B",
                "tests/security/network.py",
                "--bin-dir",
                paths["bin_dir"],
                "--doctor",
                paths["doctor"],
                "--fixture",
                paths["network_fixture"],
                "--cgroup-root",
                paths["cgroup_root"],
                "--work",
                str(work_root / "network"),
            ],
            "work": str(work_root / "network"),
        },
        {
            "id": "profiles",
            "criteria": ["AC-018"],
            "marker": "profiles",
            "required_cases": REQUIRED_CASES["profiles"],
            "command": [
                python,
                "-B",
                "tests/security/profiles.py",
                "--bin-dir",
                paths["bin_dir"],
                "--doctor",
                paths["doctor"],
                "--fixture",
                paths["fixture"],
                "--fixture-sha256",
                fixture_sha256,
                "--cgroup-root",
                paths["cgroup_root"],
                "--work",
                str(work_root / "profiles"),
            ],
            "work": str(work_root / "profiles"),
        },
    ]


def assess_case(
    case: dict[str, Any],
    record: dict[str, Any],
    stdout: bytes,
    stderr: bytes = b"",
    expected_source: str | None = None,
) -> dict[str, Any]:
    code = record.get("exit_code")
    result: dict[str, Any] = {
        "id": case["id"],
        "criteria": case["criteria"],
        "run_id": record.get("run_id"),
        "exit_code": code,
        "status": "FAIL",
        "teardown": {"status": "UNKNOWN"},
    }
    problems: list[str] = []
    if record.get("timed_out") is not False or bool(record.get("log_errors")):
        problems.append("Capture timed out or had log persistence errors")
    if "command" in case and record.get("command") != case["command"]:
        problems.append("Captured command differs from planned security check")
    if record.get("working_directory") not in (None, "."):
        problems.append("Captured working directory differs from workspace root")
    src_before = record.get("source_sha256_before")
    src_after = record.get("source_sha256_after")
    if (
        not isinstance(src_before, str)
        or not SHA.fullmatch(src_before)
        or src_after != src_before
    ):
        problems.append("Source digest missing or drifted during capture")
    elif expected_source is not None and src_before != expected_source:
        problems.append("Source digest changed between security cases")
    logs = record.get("logs")
    if not isinstance(logs, dict) or set(logs) != {"stdout", "stderr"}:
        problems.append("Capture log metadata missing stdout/stderr entries")
    else:
        for label, raw in (("stdout", stdout), ("stderr", stderr)):
            log = logs.get(label, {})
            digest = hashlib.sha256(raw).hexdigest()
            if (
                log.get("truncated") is not False
                or log.get("eof_observed") is not True
                or log.get("retained_bytes") != len(raw)
                or log.get("total_bytes") != len(raw)
                or log.get("sha256") != digest
                or log.get("full_stream_sha256") != digest
            ):
                problems.append(f"{label} stream is incomplete or does not match capture digest")
    if problems:
        result["reason"] = "; ".join(problems)
        return result
    if code == 78:
        result["status"] = "BLOCKED"
        result["reason"] = "Host or operator prerequisites blocked native execution"
        return result
    try:
        rows = _parse_events(stdout)
    except (UnicodeError, ValueError, TypeError, RecursionError) as error:
        result["reason"] = f"Invalid structured security output: {error}"
        return result
    teardown_rows = [row for row in rows if row.get("case") in {"teardown", "profile_teardown"}]
    if len(teardown_rows) == 1:
        td = teardown_rows[0]
        handles_ok = (
            not case.get("require_network_handles_closed")
            or td.get("owned_network_handles_closed") is True
        )
        if (
            td.get("status") == "PASS"
            and td.get("owned_children_reaped") is True
            and type(td.get("owned_cgroups_remaining")) is int
            and td.get("owned_cgroups_remaining") == 0
            and handles_ok
        ):
            result["teardown"] = td
    if code != 0:
        result["reason"] = f"Security check exited {code}"
        return result
    if stderr:
        result["reason"] = "Security check passed with unexpected stderr diagnostics"
        return result
    if any(row.get("status") != "PASS" for row in rows):
        result["reason"] = "Security output contained a non-PASS observation"
        return result
    names = [row.get("case") for row in rows]
    required = case.get("required_cases")
    if required is not None and names != required:
        result["reason"] = f"Observed security sub-cases {names!r} differ from required {required!r}"
        return result
    if not rows or rows[-1].get("case") != case["marker"]:
        result["reason"] = f"Expected final completion marker {case['marker']!r}"
        return result
    if result["teardown"].get("status") != "PASS":
        result["reason"] = "Verified clean teardown marker missing (or network handles unconfirmed)"
        return result
    result["status"] = "PASS"
    result["source_sha256"] = src_before
    result["reason"] = "Security suite assertions, provenance and teardown verified"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for key, env_var in ENV_BINDINGS.items():
        parser.add_argument(
            "--" + key.replace("_", "-"),
            default=os.environ.get(env_var),
            help=f"Absolute operator path (default env: {env_var})",
        )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    missing = [env_var for key, env_var in ENV_BINDINGS.items() if not getattr(args, key)]
    if missing:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "gate": "security",
                    "status": "BLOCKED",
                    "exit_code": 78,
                    "reason": "Set explicit operator paths: " + ", ".join(missing),
                    "cases": [
                        {"id": cid, "status": "NOT RUN"}
                        for cid in ("policy", "network", "profiles")
                    ],
                },
                sort_keys=True,
                indent=2,
            )
        )
        return 78
    if sys.platform != "linux" or platform.machine() != "x86_64":
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "gate": "security",
                    "status": "BLOCKED",
                    "exit_code": 78,
                    "reason": "Security gate requires Linux x86-64",
                    "cases": [],
                },
                sort_keys=True,
                indent=2,
            )
        )
        return 78
    if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgroups():
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "gate": "security",
                    "status": "BLOCKED",
                    "exit_code": 78,
                    "reason": "Run as scoped non-root UID with zero supplementary groups",
                    "cases": [],
                },
                sort_keys=True,
                indent=2,
            )
        )
        return 78

    def terminate(signum, _frame):
        signal.signal(signum, signal.SIG_DFL)
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, terminate)
    native = load("hearthrun_security_native", root / "tests/e2e/native.py")
    capture = load("hearthrun_security_capture", root / "scripts/capture.py")
    paths = {key: str(native.absolute(getattr(args, key))) for key in ENV_BINDINGS}
    work = Path(paths["work"])
    if work.exists() or work.is_symlink() or work.is_relative_to(root):
        print(json.dumps({"gate": "security", "status": "FAIL", "reason": "--work must be a NEW directory outside the source tree"}))
        return 1
    try:
        native.private_directory(work.parent)
    except Exception as error:
        print(json.dumps({"gate": "security", "status": "BLOCKED", "exit_code": 78, "reason": f"--work parent failed ownership/mode checks: {error}"}))
        return 78
    filesystem, options = native.mount_for(work.parent)
    fs = os.statvfs(work.parent)
    if filesystem != "tmpfs" or "noswap" not in options or not 0 < fs.f_blocks * fs.f_frsize <= 12_000_000_000:
        print(json.dumps({"gate": "security", "status": "BLOCKED", "exit_code": 78, "reason": "--work parent must be OS-bounded noswap tmpfs"}))
        return 78
    os.umask(0o077)
    work.mkdir(mode=0o700)
    evidence = work / "evidence"
    evidence.mkdir(mode=0o700)
    binaries_before = fingerprint_binaries(paths)
    fixture_sha256 = binaries_before["fixture"]
    plan = make_plan(paths, sys.executable, fixture_sha256)
    results = []
    failed = False
    blocked = False
    expected_source: str | None = None
    for case in plan:
        if failed or blocked:
            results.append({"id": case["id"], "criteria": case["criteria"], "status": "NOT RUN", "reason": "Preceding check failed or blocked"})
            continue
        record = capture.capture(case["command"], root, evidence, f"security-{case['id']}", case["criteria"], timeout=CASE_TIMEOUT)
        stdout = (evidence / record["logs"]["stdout"]["path"]).read_bytes()
        stderr = (evidence / record["logs"]["stderr"]["path"]).read_bytes()
        assessed = assess_case(case, record, stdout, stderr, expected_source=expected_source)
        if assessed["status"] == "PASS" and expected_source is None:
            expected_source = assessed["source_sha256"]
        results.append(assessed)
        if assessed["status"] == "BLOCKED":
            blocked = True
        elif assessed["status"] != "PASS":
            failed = True
    binaries_after = fingerprint_binaries(paths)
    binaries_stable = binaries_before == binaries_after
    if not binaries_stable:
        failed = True
    overall = "FAIL" if failed else "BLOCKED" if blocked else "PASS"
    exit_code = 1 if failed else 78 if blocked else 0
    summary = {
        "schema_version": 1,
        "gate": "security",
        "status": overall,
        "exit_code": exit_code,
        "source_sha256": expected_source,
        "binaries_stable": binaries_stable,
        "binary_digests": binaries_before,
        "cases": results,
    }
    atomic_write_json(work / "security-summary.json", summary)
    print(json.dumps(summary, sort_keys=True, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
