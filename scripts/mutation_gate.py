#!/usr/bin/env python3
"""Execute HearthRun's locked AC-020 pass/fail/pass critical native mutation campaign.

Every mutant runs in an isolated disposable source copy inside an OS-bounded noswap tmpfs
directory outside the caller's checkout. Each stage (baseline, mutated, restored) builds
into its own isolated CARGO_TARGET_DIR and verifies source/binary SHA-256 transitions and
capture provenance before deleting the disposable target directory. Missing prerequisites
or an unsupported host exit with code 78 (BLOCKED).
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
import shlex
import shutil
import stat
import subprocess
import sys
import time
from typing import Any

sys.dont_write_bytecode = True

SHA = re.compile(r"[0-9a-f]{64}\Z")

ENV_BINDINGS = {
    "jobs": "HEARTHRUN_JOBS",
    "artifact_root": "HEARTHRUN_ARTIFACT_TEST_ROOT",
    "work": "HEARTHRUN_MUTATION_WORK",
    "doctor": "HEARTHRUN_DOCTOR",
    "toolchain_bin": "HEARTHRUN_TOOLCHAIN_BIN",
    "native_cc": "HEARTHRUN_NATIVE_CC",
}

CRITICAL_MUTANTS: dict[str, dict[str, Any]] = {
    "barrier": {
        "criterion": "AC-004",
        "description": "Skip guest EXEC gate wait in launcher before execve",
        "patches": [
            {
                "file": "crates/launcher/src/main.rs",
                "target": (
                    '        if rustix::io::write(&report, b"R") != Ok(1)\n'
                    "            || !matches!(wait_byte(&gate, until), Ok(Some(b'G')))\n"
                    "        {\n"
                    "            exit_now(125);\n"
                    "        }"
                ),
                "replacement": (
                    '        if rustix::io::write(&report, b"R") != Ok(1) {\n'
                    "            exit_now(125);\n"
                    "        }"
                ),
            }
        ],
        "expected_failures": [
            "parked output directory contains an artifact",
            "guest completion appeared before this test released EXEC",
            "parked launcher",
            "withheld EXEC produced",
            "launcher exited before READY",
            "owned group lacks one exact live direct launcher",
            "READY must retain the fixed outer launcher",
        ],
    },
    "descendant": {
        "criterion": "AC-010",
        "description": "Kill only the non-detached guest leader process (via PPID+session linkage) instead of cgroup.kill",
        "patches": [
            {
                "file": "crates/launcher/src/cgroup.rs",
                "target": (
                    "    /// Request all-descendant kill; never signal a persisted numeric PID.\n"
                    "    pub fn kill(&self) -> io::Result<()> {\n"
                    "        self.kill_token()?.fire()\n"
                    "    }"
                ),
                "replacement": (
                    "    /// MUTANT: signal only the non-detached guest leader (child of pidns init in same session).\n"
                    "    pub fn kill(&self) -> io::Result<()> {\n"
                    '        let pids = parse_pid_list(&read_control(&self.fd, "cgroup.procs")?)?;\n'
                    "        let proc_meta = |pid: u32| -> Option<(u32, u32)> {\n"
                    '            let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;\n'
                    '            let tail = text.rsplit_once(") ")?.1;\n'
                    "            let mut cols = tail.split_whitespace();\n"
                    "            let ppid = cols.nth(1)?.parse::<u32>().ok()?;\n"
                    "            let session = cols.nth(1)?.parse::<u32>().ok()?;\n"
                    "            Some((ppid, session))\n"
                    "        };\n"
                    "        let sup = std::process::id();\n"
                    "        let outer = pids.iter().copied().find(|&p| proc_meta(p).map(|m| m.0) == Some(sup));\n"
                    "        let init = outer.and_then(|o| pids.iter().copied().find(|&p| proc_meta(p).map(|m| m.0) == Some(o)));\n"
                    "        let leader = init.and_then(|i| {\n"
                    "            let init_sid = proc_meta(i)?.1;\n"
                    "            pids.iter().copied().find(|&p| proc_meta(p) == Some((i, init_sid)))\n"
                    "        });\n"
                    "        if let Some(pid) = leader.and_then(|p| Pid::from_raw(p as i32)) {\n"
                    "            let _ = process::kill_process(pid, process::Signal::KILL);\n"
                    "        }\n"
                    "        Ok(())\n"
                    "    }"
                ),
            },
            {
                "file": "crates/supervisor/src/lifecycle.rs",
                "target": (
                    "                if let Some(pidfd) = &self.pidfd {\n"
                    "                    match process::pidfd_send_signal(pidfd, Signal::KILL) {\n"
                    "                        Ok(()) | Err(rustix::io::Errno::SRCH) => {}\n"
                    "                        Err(error) => return Err(error.into()),\n"
                    "                    }\n"
                    "                }"
                ),
                "replacement": (
                    "                if let Some(_pidfd) = &self.pidfd {\n"
                    "                    // MUTANT: omit outer launcher kill so init/detached descendants survive.\n"
                    "                }"
                ),
            },
        ],
        "expected_failures": [
            "terminal cleanup/result deadline expired",
            "cleanup unresolved",
            "whole-group wall cleanup was not observed",
        ],
    },
    "symlink": {
        "criterion": "AC-013",
        "description": "Follow symlinks during artifact export walk",
        "patches": [
            {
                "file": "crates/supervisor/src/artifacts.rs",
                "target": (
                    "        let before = prepare_operation(\n"
                    "            fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW),\n"
                    '            "cannot inspect artifact entry",\n'
                    "        )?;"
                ),
                "replacement": (
                    "        let before = prepare_operation(\n"
                    "            fs::statat(directory, name, AtFlags::empty()),\n"
                    '            "cannot inspect artifact entry",\n'
                    "        )?;"
                ),
            },
            {
                "file": "crates/supervisor/src/artifacts.rs",
                "target": (
                    "                let fd = prepare_operation(\n"
                    "                    fs::openat2(\n"
                    "                        directory,\n"
                    "                        name,\n"
                    "                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,\n"
                    "                        Mode::empty(),\n"
                    "                        resolve_flags(),\n"
                    "                    ),\n"
                    '                    "cannot resolve artifact file safely",\n'
                    "                )?;"
                ),
                "replacement": (
                    "                let fd = prepare_operation(\n"
                    "                    fs::openat2(\n"
                    "                        directory,\n"
                    "                        name,\n"
                    "                        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,\n"
                    "                        Mode::empty(),\n"
                    "                        ResolveFlags::empty(),\n"
                    "                    ),\n"
                    '                    "cannot resolve artifact file safely",\n'
                    "                )?;"
                ),
            },
        ],
        "expected_failures": [
            "unsafe or over-limit synthetic artifact tree was published",
        ],
    },
    "terminal": {
        "criterion": "AC-011",
        "description": "Emit terminal CANCELLED before waiting for populated=0 and launcher reap",
        "patches": [
            {
                "file": "crates/supervisor/src/scheduler.rs",
                "target": (
                    "            if !job.native.quiescent()? {\n"
                    '                #[cfg(feature = "guest-rusage-verification")]\n'
                    "                if job.stop.is_none() {\n"
                    "                    job.native.stop_after_reap()?;\n"
                    "                } else {\n"
                    "                    job.native.stop()?;\n"
                    "                }\n"
                    '                #[cfg(not(feature = "guest-rusage-verification"))]\n'
                    "                job.native.stop()?;\n"
                    "                return Ok(false);\n"
                    "            }"
                ),
                "replacement": (
                    "            if let Some((state, reason)) = job.stop {\n"
                    "                if self.records[&job.id].state != state {\n"
                    "                    self.exporting(&job.id, None)?;\n"
                    "                    self.finish(&job.id, state, Some(reason), None, (&[], &[]), (false, false))?;\n"
                    "                }\n"
                    "                return Ok(false);\n"
                    "            }\n"
                    "            if !job.native.quiescent()? {\n"
                    "                job.native.stop()?;\n"
                    "                return Ok(false);\n"
                    "            }"
                ),
            }
        ],
        "expected_failures": [
            "terminal state reported before observed cleanup",
            "publication began while cleanup was pending",
        ],
    },
    "policy": {
        "criterion": "AC-008",
        "description": "Omit x86-64 architecture and x32 syscall-bit checks from seccomp prefix",
        "patches": [
            {
                "file": "crates/launcher/src/policy.rs",
                "target": (
                    "    let mut program = vec![\n"
                    "        instruction(0x20, 0, 0, 4),                 // LD W ABS seccomp_data.arch\n"
                    "        instruction(0x15, 1, 0, AUDIT_ARCH_X86_64), // JEQ expected -> skip KILL\n"
                    "        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),\n"
                    "        instruction(0x20, 0, 0, 0), // LD W ABS seccomp_data.nr\n"
                    "        instruction(0x45, 0, 1, X32_SYSCALL_BIT), // JSET x32 -> KILL\n"
                    "        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),\n"
                    "        instruction(0x15, 0, 1, libc::SYS_clone3 as u32), // JEQ clone3 -> ENOSYS\n"
                    "        instruction(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),\n"
                    "    ];"
                ),
                "replacement": (
                    "    let _ = (AUDIT_ARCH_X86_64, X32_SYSCALL_BIT);\n"
                    "    let mut program = vec![\n"
                    "        instruction(0x20, 0, 0, 0), // LD W ABS seccomp_data.nr\n"
                    "        instruction(0x15, 0, 1, libc::SYS_clone3 as u32), // JEQ clone3 -> ENOSYS\n"
                    "        instruction(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),\n"
                    "    ];"
                ),
            }
        ],
        "expected_failures": [
            "x32 identity query lacks exact controlled SIGSYS termination",
            "expected FAILED, observed SUCCEEDED",
            "successful policy probe lacks normal exit",
        ],
    },
    "publication": {
        "criterion": "AC-016",
        "description": "Ignore fsync error on result parent directory in Publisher::publish",
        "patches": [
            {
                "file": "crates/supervisor/src/artifacts.rs",
                "target": (
                    "        persist!(\n"
                    "            io self,\n"
                    '            "result parent fsync",\n'
                    "            fs::fsync(&self.results),\n"
                    '            "cannot sync committed result parent",\n'
                    "        )?;"
                ),
                "replacement": (
                    "        let _ = persist!(\n"
                    "            io self,\n"
                    '            "result parent fsync",\n'
                    "            fs::fsync(&self.results),\n"
                    '            "cannot sync committed result parent",\n'
                    "        );"
                ),
            }
        ],
        "expected_failures": [
            "result parent fsync did not reject publication",
        ],
    },
}


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"Cannot load helper: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    raw = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write persisting mutation summary")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_capture_provenance(record: dict[str, Any], evidence: Path) -> str:
    if record.get("timed_out") is not False or bool(record.get("log_errors")):
        raise RuntimeError(f"Capture {record.get('run_id')} timed out or had log errors")
    before = record.get("source_sha256_before")
    after = record.get("source_sha256_after")
    if not isinstance(before, str) or not SHA.fullmatch(before) or after != before:
        raise RuntimeError(f"Capture {record.get('run_id')} lacked stable source_sha256")
    logs = record.get("logs", {})
    if not isinstance(logs, dict) or set(logs) != {"stdout", "stderr"}:
        raise RuntimeError(f"Capture {record.get('run_id')} missing stdout/stderr metadata")
    for label in ("stdout", "stderr"):
        log = logs[label]
        raw = (evidence / log["path"]).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if (
            log.get("truncated") is not False
            or log.get("eof_observed") is not True
            or log.get("retained_bytes") != len(raw)
            or log.get("total_bytes") != len(raw)
            or log.get("sha256") != digest
            or log.get("full_stream_sha256") != digest
        ):
            raise RuntimeError(f"Capture {record.get('run_id')} {label} stream failed integrity check")
    return before


def apply_patches(source_root: Path, patches: list[dict[str, str]]) -> dict[str, bytes]:
    originals: dict[str, bytes] = {}
    for patch in patches:
        rel = patch["file"]
        path = source_root / rel
        raw = path.read_bytes()
        if rel not in originals:
            originals[rel] = raw
        text = raw.decode("utf-8")
        count = text.count(patch["target"])
        if count != 1:
            raise ValueError(f"Mutant target in {rel} matched {count} times (expected exactly 1)")
        updated = text.replace(patch["target"], patch["replacement"], 1)
        path.write_bytes(updated.encode("utf-8"))
    return originals


def restore_originals(source_root: Path, originals: dict[str, bytes]) -> None:
    for rel, raw in originals.items():
        path = source_root / rel
        path.write_bytes(raw)
        if hashlib.sha256(path.read_bytes()).hexdigest() != hashlib.sha256(raw).hexdigest():
            raise ValueError(f"Restore verification failed for {rel}")


def evaluate_pass_fail_pass(
    mutant_id: str,
    baseline_exit: int,
    mutated_exit: int,
    mutated_output: str,
    expected_failures: list[str],
    restored_exit: int,
    baseline_source: str | None = None,
    mutated_source: str | None = None,
    restored_source: str | None = None,
    baseline_binary: str | None = None,
    mutated_binary: str | None = None,
) -> dict[str, Any]:
    if baseline_source and mutated_source and baseline_source == mutated_source:
        return {
            "mutant": mutant_id,
            "status": "FAIL",
            "stage": "mutated",
            "reason": "Mutated source SHA-256 did not change from baseline",
        }
    if baseline_source and restored_source and baseline_source != restored_source:
        return {
            "mutant": mutant_id,
            "status": "FAIL",
            "stage": "restored",
            "reason": "Restored source SHA-256 does not match baseline",
        }
    if baseline_binary and mutated_binary and baseline_binary == mutated_binary:
        return {
            "mutant": mutant_id,
            "status": "FAIL",
            "stage": "mutated",
            "reason": "Mutated build produced an identical binary digest to baseline (possible stale binary reuse)",
        }
    matched = [sig for sig in expected_failures if sig in mutated_output]
    if baseline_exit != 0:
        return {
            "mutant": mutant_id,
            "status": "FAIL",
            "stage": "baseline",
            "reason": f"Baseline check failed with exit {baseline_exit}",
        }
    if mutated_exit == 0:
        return {
            "mutant": mutant_id,
            "status": "FAIL",
            "stage": "mutated",
            "reason": "MUTANT SURVIVED: test passed despite injected defect",
        }
    if not matched:
        return {
            "mutant": mutant_id,
            "status": "FAIL",
            "stage": "mutated",
            "reason": "Mutated test failed, but without any declared expected failure signature",
        }
    if restored_exit != 0:
        return {
            "mutant": mutant_id,
            "status": "FAIL",
            "stage": "restored",
            "reason": f"Restored baseline failed with exit {restored_exit}",
        }
    out: dict[str, Any] = {
        "mutant": mutant_id,
        "status": "PASS",
        "baseline_exit": baseline_exit,
        "mutated_exit": mutated_exit,
        "restored_exit": restored_exit,
        "matched_signatures": matched,
    }
    if baseline_source:
        out["baseline_source_sha256"] = baseline_source
        out["mutated_source_sha256"] = mutated_source
        out["restored_source_sha256"] = restored_source
    if baseline_binary:
        out["baseline_binary_sha256"] = baseline_binary
        out["mutated_binary_sha256"] = mutated_binary
    return out


def validate_catalog(source_root: Path) -> list[str]:
    errors = []
    for name, spec in CRITICAL_MUTANTS.items():
        for idx, patch in enumerate(spec["patches"]):
            path = source_root / patch["file"]
            if not path.is_file():
                errors.append(f"{name}[{idx}]: missing file {patch['file']}")
                continue
            text = path.read_text(encoding="utf-8")
            count = text.count(patch["target"])
            if count != 1:
                errors.append(f"{name}[{idx}]: target matched {count} times in {patch['file']}")
    return errors


def _clean_env(toolchain_bin: Path, target_dir: Path, tmp_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": f"{toolchain_bin}:/usr/bin:/bin",
        "LANG": "C",
        "TZ": "UTC",
        "HOME": str(tmp_dir),
        "TMPDIR": str(tmp_dir),
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_INCREMENTAL": "0",
        "CARGO_BUILD_JOBS": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for key in ("CARGO_HOME", "RUSTUP_HOME", "ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    if extra:
        env.update(extra)
    return env


def _run_captured(
    capture_mod,
    argv: list[str],
    cwd: Path,
    evidence: Path,
    category: str,
    criteria: list[str],
    env: dict[str, str],
    timeout: int = 300,
) -> tuple[dict[str, Any], str, str]:
    old_env = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        record = capture_mod.capture(argv, cwd, evidence, category, criteria, timeout=timeout)
    finally:
        os.environ.clear()
        os.environ.update(old_env)
    source_sha = verify_capture_provenance(record, evidence)
    stdout = (evidence / record["logs"]["stdout"]["path"]).read_text(encoding="utf-8", errors="replace")
    stderr = (evidence / record["logs"]["stderr"]["path"]).read_text(encoding="utf-8", errors="replace")
    return record, stdout + "\n" + stderr, source_sha


def _compile_fixture(native_cc: list[str], source: Path, out: Path, env: dict[str, str]) -> str:
    subprocess.run(
        [*native_cc, "-std=c11", "-static", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(out)],
        env=env,
        check=True,
        capture_output=True,
        timeout=120,
    )
    return sha256_file(out)


def _ensure_empty_jobs(jobs: Path) -> None:
    leftovers = [p.name for p in jobs.iterdir() if p.is_dir()]
    if leftovers:
        raise RuntimeError(f"Owned jobs root not empty before/after mutant stage: {leftovers}")


def _find_test_binary(target_dir: Path, prefix: str) -> Path:
    deps = target_dir / "debug" / "deps"
    candidates = [
        p for p in deps.iterdir()
        if p.is_file() and os.access(p, os.X_OK) and p.name.startswith(prefix) and "." not in p.name
    ]
    if not candidates:
        raise RuntimeError(f"Compiled test binary with prefix {prefix!r} not found in {deps}")
    candidates.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    return candidates[0]


def _run_stage(
    mutant_id: str,
    stage: str,
    copy_src: Path,
    stage_work: Path,
    evidence: Path,
    capture_mod,
    ctx: dict[str, Any],
) -> dict[str, Any]:
    """Run one isolated stage with its own fresh CARGO_TARGET_DIR, returning exit/output/digests."""
    criterion = CRITICAL_MUTANTS[mutant_id]["criterion"]
    stage_work.mkdir(mode=0o700, exist_ok=True)
    tmp_dir = stage_work / "tmp"
    tmp_dir.mkdir(mode=0o700, exist_ok=True)
    # Protocol requirement: isolate target directory per stage; never reuse baseline binaries.
    target_dir = stage_work / "target"
    target_dir.mkdir(mode=0o700, exist_ok=False)
    cargo = str(ctx["toolchain_bin"] / "cargo")
    env = _clean_env(ctx["toolchain_bin"], target_dir, tmp_dir)
    run_ids: list[str] = []
    source_shas: set[str] = set()
    binary_sha = ""
    try:
        if mutant_id == "barrier":
            b_rec, b_out, s1 = _run_captured(
                capture_mod,
                [
                    cargo, "test", "--locked", "--offline", "--no-run",
                    "-p", "hearthrun-supervisor", "--features", "native-verification",
                    "--test", "barrier_acceptance",
                ],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-build-test", [criterion, "AC-020"], env,
            )
            run_ids.append(b_rec["run_id"])
            source_shas.add(s1)
            if b_rec["exit_code"] != 0:
                raise RuntimeError(f"build failed in {mutant_id}/{stage}: {b_out[-1000:]}")
            l_rec, l_out, s2 = _run_captured(
                capture_mod,
                [cargo, "build", "--locked", "--offline", "-p", "hearthrun-launcher"],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-build-launcher", [criterion, "AC-020"], env,
            )
            run_ids.append(l_rec["run_id"])
            source_shas.add(s2)
            if l_rec["exit_code"] != 0:
                raise RuntimeError(f"launcher build failed in {mutant_id}/{stage}: {l_out[-1000:]}")
            binary_sha = sha256_file(target_dir / "debug/hearthrun-launcher")
            parent = stage_work / "barrier-parent"
            parent.mkdir(mode=0o700)
            run_env = _clean_env(
                ctx["toolchain_bin"],
                target_dir,
                tmp_dir,
                {
                    "HEARTHRUN_BARRIER_PARENT": str(parent),
                    "HEARTHRUN_LAUNCHER": str(target_dir / "debug/hearthrun-launcher"),
                    "HEARTHRUN_FIXTURE": str(ctx["task_fixture"]),
                    "HEARTHRUN_PROFILE_FIXTURE_SHA256": ctx["task_sha256"],
                    "HEARTHRUN_DOCTOR": str(ctx["doctor"]),
                    "HEARTHRUN_JOBS": str(ctx["jobs"]),
                },
            )
            r_rec, r_out, s3 = _run_captured(
                capture_mod,
                [
                    cargo, "test", "--locked", "--offline",
                    "-p", "hearthrun-supervisor", "--features", "native-verification",
                    "--test", "barrier_acceptance", "--", "--nocapture", "--test-threads=1",
                ],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-run", [criterion, "AC-020"], run_env,
            )
            run_ids.append(r_rec["run_id"])
            source_shas.add(s3)
            exit_code, output = r_rec["exit_code"], r_out

        elif mutant_id == "descendant":
            b_rec, b_out, s1 = _run_captured(
                capture_mod,
                [cargo, "build", "--locked", "--offline", "--workspace"],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-build", [criterion, "AC-020"], env,
            )
            run_ids.append(b_rec["run_id"])
            source_shas.add(s1)
            if b_rec["exit_code"] != 0:
                raise RuntimeError(f"workspace build failed in {mutant_id}/{stage}: {b_out[-1000:]}")
            binary_sha = sha256_file(target_dir / "debug/hearthrun-supervisor")
            r_rec, r_out, s2 = _run_captured(
                capture_mod,
                [
                    sys.executable, "-B", "tests/integration/scheduler.py", "--case", "cancel",
                    "--bin-dir", str(target_dir / "debug"),
                    "--doctor", str(ctx["doctor"]),
                    "--fixture", str(ctx["task_fixture"]),
                    "--cgroup-root", str(ctx["jobs"]),
                    "--work", str(stage_work / "cancel-run"),
                ],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-run", [criterion, "AC-020"], env,
            )
            run_ids.append(r_rec["run_id"])
            source_shas.add(s2)
            exit_code, output = r_rec["exit_code"], r_out

        elif mutant_id == "symlink":
            run_env = _clean_env(
                ctx["toolchain_bin"], target_dir, tmp_dir,
                {"HEARTHRUN_ARTIFACT_TEST_ROOT": str(ctx["artifact_root"])},
            )
            r_rec, r_out, s1 = _run_captured(
                capture_mod,
                [
                    cargo, "test", "--locked", "--offline",
                    "-p", "hearthrun-supervisor", "--features", "native-verification",
                    "--test", "artifact_acceptance", "symlink", "--", "--nocapture", "--test-threads=1",
                ],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-run", [criterion, "AC-020"], run_env,
            )
            run_ids.append(r_rec["run_id"])
            source_shas.add(s1)
            binary_sha = sha256_file(_find_test_binary(target_dir, "artifact_acceptance-"))
            exit_code, output = r_rec["exit_code"], r_out

        elif mutant_id == "terminal":
            l_rec, l_out, s1 = _run_captured(
                capture_mod,
                [cargo, "build", "--locked", "--offline", "-p", "hearthrun-launcher"],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-build-launcher", [criterion, "AC-020"], env,
            )
            run_ids.append(l_rec["run_id"])
            source_shas.add(s1)
            if l_rec["exit_code"] != 0:
                raise RuntimeError(f"launcher build failed in {mutant_id}/{stage}: {l_out[-1000:]}")
            run_env = _clean_env(
                ctx["toolchain_bin"],
                target_dir,
                tmp_dir,
                {
                    "HEARTHRUN_TERMINAL_TEST_WORK": str(stage_work / "terminal-work"),
                    "HEARTHRUN_TERMINAL_TEST_LAUNCHER": str(target_dir / "debug/hearthrun-launcher"),
                    "HEARTHRUN_TERMINAL_TEST_DOCTOR": str(ctx["doctor"]),
                    "HEARTHRUN_TERMINAL_TEST_FIXTURE": str(ctx["task_fixture"]),
                    "HEARTHRUN_JOBS": str(ctx["jobs"]),
                },
            )
            r_rec, r_out, s2 = _run_captured(
                capture_mod,
                [
                    cargo, "test", "--locked", "--offline",
                    "-p", "hearthrun-supervisor", "--features", "native-verification",
                    "--lib", "scheduler::terminal::delayed_cleanup_retains_slot_and_blocks_result",
                    "--", "--exact", "--nocapture", "--test-threads=1",
                ],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-run", [criterion, "AC-020"], run_env,
            )
            run_ids.append(r_rec["run_id"])
            source_shas.add(s2)
            binary_sha = sha256_file(_find_test_binary(target_dir, "hearthrun_supervisor-"))
            exit_code, output = r_rec["exit_code"], r_out

        elif mutant_id == "policy":
            b_rec, b_out, s1 = _run_captured(
                capture_mod,
                [cargo, "build", "--locked", "--offline", "--workspace"],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-build", [criterion, "AC-020"], env,
            )
            run_ids.append(b_rec["run_id"])
            source_shas.add(s1)
            if b_rec["exit_code"] != 0:
                raise RuntimeError(f"workspace build failed in {mutant_id}/{stage}: {b_out[-1000:]}")
            binary_sha = sha256_file(target_dir / "debug/hearthrun-launcher")
            r_rec, r_out, s2 = _run_captured(
                capture_mod,
                [
                    sys.executable, "-B", "tests/security/policy.py", "--case", "seccomp",
                    "--bin-dir", str(target_dir / "debug"),
                    "--doctor", str(ctx["doctor"]),
                    "--fixture", str(ctx["policy_fixture"]),
                    "--cgroup-root", str(ctx["jobs"]),
                    "--work", str(stage_work / "policy-run"),
                ],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-run", [criterion, "AC-020"], env,
            )
            run_ids.append(r_rec["run_id"])
            source_shas.add(s2)
            exit_code, output = r_rec["exit_code"], r_out

        elif mutant_id == "publication":
            run_env = _clean_env(
                ctx["toolchain_bin"], target_dir, tmp_dir,
                {"HEARTHRUN_ARTIFACT_TEST_ROOT": str(ctx["artifact_root"])},
            )
            r_rec, r_out, s1 = _run_captured(
                capture_mod,
                [
                    cargo, "test", "--locked", "--offline",
                    "-p", "hearthrun-supervisor", "--features", "native-verification",
                    "--lib", "artifacts::injected_faults::every_result_persistence_error_surfaces_without_a_receipt",
                    "--", "--exact", "--nocapture", "--test-threads=1",
                ],
                copy_src, evidence, f"mutant-{mutant_id}-{stage}-run", [criterion, "AC-020"], run_env,
            )
            run_ids.append(r_rec["run_id"])
            source_shas.add(s1)
            binary_sha = sha256_file(_find_test_binary(target_dir, "hearthrun_supervisor-"))
            exit_code, output = r_rec["exit_code"], r_out

        else:
            raise ValueError(f"Unsupported mutant: {mutant_id}")
    finally:
        # Immediately reclaim isolated target dir so peak tmpfs stays bounded.
        shutil.rmtree(target_dir, ignore_errors=True)

    if len(source_shas) != 1:
        raise RuntimeError(f"Source digest drifted across commands in {mutant_id}/{stage}")
    return {
        "exit_code": exit_code,
        "output": output,
        "run_ids": run_ids,
        "source_sha256": next(iter(source_shas)),
        "binary_sha256": binary_sha,
    }


def run_meta_control(copy_src: Path, work: Path, evidence: Path, capture_mod, ctx: dict[str, Any]) -> dict[str, Any]:
    """AC-020 negative control: weaken the symlink test on a disposable copy, run all three
    isolated stages (baseline, mutated, restored), and prove evaluate_pass_fail_pass catches survival."""
    test_file = copy_src / "tests/acceptance_locked/artifacts.rs"
    orig_test = test_file.read_bytes()
    text = orig_test.decode("utf-8")
    weakened = text.replace(
        'fn symlink_to_local_synthetic_file_is_refused_before_staging() {\n'
        '    let fixture = Fixture::new();\n'
        '    file(&fixture.output.join("target.txt"), b"abc");\n'
        '    symlink("target.txt", fixture.output.join("alias.txt")).unwrap();\n'
        '    fixture.reject();',
        'fn symlink_to_local_synthetic_file_is_refused_before_staging() {\n'
        '    let fixture = Fixture::new();\n'
        '    file(&fixture.output.join("target.txt"), b"abc");\n'
        '    symlink("target.txt", fixture.output.join("alias.txt")).unwrap();\n'
        '    let _ = fixture.publisher().commit(JOB, metadata(), Some(fixture.output_fd()), b"", b"");',
        1,
    ).replace(
        'fn symlink_to_a_synthetic_sibling_outside_output_is_refused() {\n'
        '    let fixture = Fixture::new();\n'
        '    file(&fixture.base.join("sibling.txt"), b"abc");\n'
        '    symlink("../sibling.txt", fixture.output.join("alias.txt")).unwrap();\n'
        '    fixture.reject();',
        'fn symlink_to_a_synthetic_sibling_outside_output_is_refused() {\n'
        '    let fixture = Fixture::new();\n'
        '    file(&fixture.base.join("sibling.txt"), b"abc");\n'
        '    symlink("../sibling.txt", fixture.output.join("alias.txt")).unwrap();\n'
        '    let _ = fixture.publisher().commit(JOB, metadata(), Some(fixture.output_fd()), b"", b"");',
        1,
    )
    if weakened == text:
        raise ValueError("Failed to weaken symlink tests for meta-control")
    meta_work = work / "meta-control"
    meta_work.mkdir(mode=0o700)
    test_file.write_bytes(weakened.encode("utf-8"))
    try:
        base = _run_stage("symlink", "meta-baseline", copy_src, meta_work / "baseline", evidence, capture_mod, ctx)
        originals = apply_patches(copy_src, CRITICAL_MUTANTS["symlink"]["patches"])
        try:
            mut = _run_stage("symlink", "meta-mutated", copy_src, meta_work / "mutated", evidence, capture_mod, ctx)
        finally:
            restore_originals(copy_src, originals)
        rest = _run_stage("symlink", "meta-restored", copy_src, meta_work / "restored", evidence, capture_mod, ctx)
    finally:
        test_file.write_bytes(orig_test)
    verdict = evaluate_pass_fail_pass(
        "symlink-weakened-meta-control",
        baseline_exit=base["exit_code"],
        mutated_exit=mut["exit_code"],
        mutated_output=mut["output"],
        expected_failures=CRITICAL_MUTANTS["symlink"]["expected_failures"],
        restored_exit=rest["exit_code"],
        baseline_source=base["source_sha256"],
        mutated_source=mut["source_sha256"],
        restored_source=rest["source_sha256"],
        baseline_binary=base["binary_sha256"],
        mutated_binary=mut["binary_sha256"],
    )
    caught = (
        base["exit_code"] == 0
        and rest["exit_code"] == 0
        and mut["exit_code"] == 0
        and verdict["status"] == "FAIL"
        and "MUTANT SURVIVED" in verdict.get("reason", "")
    )
    return {
        "status": "PASS" if caught else "FAIL",
        "meta_control_caught_survival": caught,
        "weakened_baseline_exit": base["exit_code"],
        "weakened_mutated_exit": mut["exit_code"],
        "weakened_restored_exit": rest["exit_code"],
        "harness_verdict": verdict,
        "run_ids": base["run_ids"] + mut["run_ids"] + rest["run_ids"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="List locked critical mutants and validate targets")
    parser.add_argument("--mutants", default=",".join(CRITICAL_MUTANTS), help="Comma-separated subset of critical mutants")
    parser.add_argument("--meta-control", action="store_true", help="Also run the AC-020 weakened-test meta-control")
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    for key, env_var in ENV_BINDINGS.items():
        parser.add_argument("--" + key.replace("_", "-"), default=os.environ.get(env_var), help=f"Default env: {env_var}")
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    if args.list:
        errors = validate_catalog(root)
        print(
            json.dumps(
                {
                    "mutants": {
                        k: {"criterion": v["criterion"], "description": v["description"], "files": [p["file"] for p in v["patches"]]}
                        for k, v in CRITICAL_MUTANTS.items()
                    },
                    "target_validation_errors": errors,
                },
                sort_keys=True,
                indent=2,
            )
        )
        return 1 if errors else 0

    selected = [m.strip() for m in args.mutants.split(",") if m.strip()]
    unknown = [m for m in selected if m not in CRITICAL_MUTANTS]
    if unknown:
        print(json.dumps({"gate": "mutation", "status": "FAIL", "reason": f"Unknown mutants: {unknown}"}))
        return 1

    missing = [env_var for key, env_var in ENV_BINDINGS.items() if not getattr(args, key)]
    if missing:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "gate": "mutation",
                    "status": "BLOCKED",
                    "exit_code": 78,
                    "reason": "Set explicit operator paths: " + ", ".join(missing),
                    "mutants": {m: {"status": "NOT RUN"} for m in selected},
                },
                sort_keys=True,
                indent=2,
            )
        )
        return 78
    if sys.platform != "linux" or platform.machine() != "x86_64" or os.getuid() == 0 or os.getgroups():
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "gate": "mutation",
                    "status": "BLOCKED",
                    "exit_code": 78,
                    "reason": "Mutation gate requires non-root Linux x86-64 with zero supplementary groups",
                    "mutants": {m: {"status": "NOT RUN"} for m in selected},
                },
                sort_keys=True,
                indent=2,
            )
        )
        return 78

    cat_errors = validate_catalog(root)
    if cat_errors:
        print(json.dumps({"gate": "mutation", "status": "FAIL", "errors": cat_errors}))
        return 1

    native = load("hearthrun_mutation_native", root / "tests/e2e/native.py")
    capture = load("hearthrun_mutation_capture", root / "scripts/capture.py")
    work = native.absolute(args.work)
    if work.exists() or work.is_symlink() or work.is_relative_to(root):
        print(json.dumps({"gate": "mutation", "status": "FAIL", "reason": "--work must be a NEW directory outside the source tree"}))
        return 1
    try:
        native.private_directory(work.parent)
    except Exception as error:
        print(json.dumps({"gate": "mutation", "status": "BLOCKED", "exit_code": 78, "reason": f"--work parent failed ownership/mode checks: {error}"}))
        return 78
    filesystem, options = native.mount_for(work.parent)
    fs = os.statvfs(work.parent)
    if filesystem != "tmpfs" or "noswap" not in options or not 0 < fs.f_blocks * fs.f_frsize <= 12_000_000_000:
        print(json.dumps({"gate": "mutation", "status": "BLOCKED", "exit_code": 78, "reason": "--work parent must be OS-bounded noswap tmpfs"}))
        return 78
    os.umask(0o077)
    work.mkdir(mode=0o700)
    evidence = work / "evidence"
    evidence.mkdir(mode=0o700)
    copy_src = work / "source"
    shutil.copytree(root, copy_src, ignore=shutil.ignore_patterns(".git", ".work", "target", "__pycache__"))
    fixtures_dir = work / "fixtures"
    fixtures_dir.mkdir(mode=0o700)
    cc_env = _clean_env(Path(args.toolchain_bin), work / "cc-target", work)
    native_cc = shlex.split(args.native_cc)
    task_fixture = fixtures_dir / "hearthrun-native-task"
    policy_fixture = fixtures_dir / "hearthrun-policy-probe"
    task_sha256 = _compile_fixture(native_cc, copy_src / "fixtures/native/task.c", task_fixture, cc_env)
    _compile_fixture(native_cc, copy_src / "fixtures/native/policy_probe.c", policy_fixture, cc_env)

    ctx = {
        "jobs": native.absolute(args.jobs),
        "artifact_root": native.absolute(args.artifact_root),
        "doctor": native.absolute(args.doctor),
        "toolchain_bin": native.absolute(args.toolchain_bin),
        "task_fixture": task_fixture,
        "task_sha256": task_sha256,
        "policy_fixture": policy_fixture,
    }
    _ensure_empty_jobs(ctx["jobs"])

    results: dict[str, Any] = {}
    all_passed = True
    for mutant_id in selected:
        spec = CRITICAL_MUTANTS[mutant_id]
        m_work = work / f"run-{mutant_id}"
        m_work.mkdir(mode=0o700)
        t0 = time.monotonic()
        base = _run_stage(mutant_id, "baseline", copy_src, m_work / "baseline", evidence, capture, ctx)
        _ensure_empty_jobs(ctx["jobs"])
        originals = apply_patches(copy_src, spec["patches"])
        try:
            mut = _run_stage(mutant_id, "mutated", copy_src, m_work / "mutated", evidence, capture, ctx)
            _ensure_empty_jobs(ctx["jobs"])
        finally:
            restore_originals(copy_src, originals)
        rest = _run_stage(mutant_id, "restored", copy_src, m_work / "restored", evidence, capture, ctx)
        _ensure_empty_jobs(ctx["jobs"])
        verdict = evaluate_pass_fail_pass(
            mutant_id,
            baseline_exit=base["exit_code"],
            mutated_exit=mut["exit_code"],
            mutated_output=mut["output"],
            expected_failures=spec["expected_failures"],
            restored_exit=rest["exit_code"],
            baseline_source=base["source_sha256"],
            mutated_source=mut["source_sha256"],
            restored_source=rest["source_sha256"],
            baseline_binary=base["binary_sha256"],
            mutated_binary=mut["binary_sha256"],
        )
        verdict.update(
            {
                "criterion": spec["criterion"],
                "description": spec["description"],
                "duration_seconds": round(time.monotonic() - t0, 2),
                "isolated_targets": True,
                "run_ids": {"baseline": base["run_ids"], "mutated": mut["run_ids"], "restored": rest["run_ids"]},
            }
        )
        results[mutant_id] = verdict
        if verdict["status"] != "PASS":
            all_passed = False

    meta_result = None
    if args.meta_control:
        meta_result = run_meta_control(copy_src, work, evidence, capture, ctx)
        _ensure_empty_jobs(ctx["jobs"])
        if meta_result["status"] != "PASS":
            all_passed = False

    summary = {
        "schema_version": 1,
        "gate": "mutation",
        "status": "PASS" if all_passed else "FAIL",
        "exit_code": 0 if all_passed else 1,
        "isolated_targets_per_stage": True,
        "mutants": results,
        "meta_control": meta_result,
    }
    atomic_write_json(work / "mutation-summary.json", summary)
    print(json.dumps(summary, sort_keys=True, indent=2))
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
