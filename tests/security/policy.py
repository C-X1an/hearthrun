#!/usr/bin/env python3
"""Finite native policy checks through the real CLI/supervisor/launcher.

Compile only within the existing bounded toolchain area:
  musl-gcc -std=c11 -static -O2 -Wall -Wextra -Werror fixtures/native/policy_probe.c -o ABS_STATIC_POLICY
Machine-capture on the prepared Linux host (all paths absolute):
  python3 tests/security/policy.py --bin-dir ABS_DEBUG --doctor ABS_DOCTOR \
    --fixture ABS_STATIC_POLICY --cgroup-root ABS_JOBS --work ABS_NEW_WORK

Reuses the e2e harness's OS-bounded noswap storage, process deadlines, owner-only
IPC, result hashing, non-CLOEXEC control-pipe FD injection and cleanup.
Provisions no host capabilities. Network listeners (tests/security/network.py)
and pass/fail/pass mutation controls (scripts/mutation_gate.py) run separately.
"""
from __future__ import annotations

import argparse
import errno
import importlib.util
import os
from pathlib import Path
import re
import secrets
import signal
import sys
from typing import Any

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("hearthrun_native_policy_helper", Path(__file__).resolve().parents[1] / "e2e" / "native.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("native e2e helper is unavailable")
native = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = native
SPEC.loader.exec_module(native)


class PolicySuite(native.Harness):
    def __init__(self, args: argparse.Namespace):
        super().__init__(args)
        # Use a synthetic operator-home directory inside the owned work area so
        # no personal OS username or host $HOME path is persisted in job records.
        self.synthetic_home_canary: Path | None = None
        self.synthetic_home_bytes: bytes = b""
        self.injected_fd: int | None = None
        self.injected_fd_canary: bytes = b""
        self.injected_fd_provenance: dict[str, Any] = {}

    def verify_supervisor_inherited_fd(self, fd: int) -> dict[str, Any]:
        native.require(self.server is not None, "supervisor is not running")
        pid = self.server.proc.pid
        mine = os.fstat(fd)
        theirs = os.stat(f"/proc/{pid}/fd/{fd}")
        native.require((mine.st_dev, mine.st_ino) == (theirs.st_dev, theirs.st_ino),
                       "supervisor did not inherit the exact owned control descriptor")
        fdinfo = Path(f"/proc/{pid}/fdinfo/{fd}").read_text(encoding="ascii")
        flags_line = next((line for line in fdinfo.splitlines() if line.startswith("flags:")), None)
        native.require(flags_line is not None, "supervisor fdinfo lacked flags")
        flags = int(flags_line.split(":", 1)[1].strip(), 8)
        native.require((flags & os.O_CLOEXEC) == 0, "injected descriptor unexpectedly has O_CLOEXEC in supervisor")
        return {"supervisor_pid": pid, "fd": fd, "inode": mine.st_ino, "cloexec_clear_in_supervisor": True}

    def exercise(self, selected_case: str = "all") -> None:
        native.require(selected_case in {"all", "isolation", "seccomp"}, "unknown policy case")
        # This synthetic secret reaches the owned supervisor, never the caller's
        # real environment. The guest must still observe exactly three entries.
        self.secret = secrets.token_hex(24).encode("ascii")
        self.environment["SECRET_CANARY"] = self.secret.decode("ascii")
        code, stdout, _ = self.command([str(self.bin_dir / "hearthrun-supervisor"), "install-profile", str(self.state), "example", str(self.fixture)])
        native.require(code == 0 and native.strict_json(stdout).get("profile_id") == "example", "approved policy profile installation failed")
        # Inject one owned non-CLOEXEC pipe descriptor into the supervisor process
        # so the guest FD scan and unread-canary check prove real descriptor stripping.
        read_fd, write_fd = os.pipe()
        try:
            self.injected_fd_canary = b"synthetic-injected-fd:" + secrets.token_hex(16).encode("ascii") + b"\n"
            native.require(os.write(write_fd, self.injected_fd_canary) == len(self.injected_fd_canary),
                           "short write to synthetic control pipe")
        finally:
            os.close(write_fd)
        os.set_inheritable(read_fd, True)
        self.injected_fd = read_fd
        self.start(pass_fds=(read_fd,))
        self.injected_fd_provenance = self.verify_supervisor_inherited_fd(read_fd)
        self.case("doctor_and_socket", self.doctor_case)
        self.canary = self.work / "host-canary.txt"
        self.canary_bytes = b"synthetic-host-canary:" + secrets.token_hex(24).encode("ascii") + b"\n"
        native.write_synthetic(self.canary, self.canary_bytes)
        self.canary_identity = (self.canary.stat().st_dev, self.canary.stat().st_ino)
        synthetic_home_dir = self.work / "synthetic-home"
        synthetic_home_dir.mkdir(mode=0o700)
        self.synthetic_home_canary = synthetic_home_dir / "credentials.txt"
        self.synthetic_home_bytes = b"synthetic-home-canary:" + secrets.token_hex(16).encode("ascii") + b"\n"
        native.write_synthetic(self.synthetic_home_canary, self.synthetic_home_bytes)
        self.input_bytes = b"synthetic-staged-policy-input:" + secrets.token_hex(16).encode("ascii") + b"\n"
        source = self.work / "probe.txt"
        native.write_synthetic(source, self.input_bytes)
        self.stage = self.cli("stage", f"probe.txt={source}").get("stage_id")
        native.require(isinstance(self.stage, str) and native.ID.fullmatch(self.stage) is not None, "stage lacks actual identity")
        self.case("filesystem_environment_descriptors_and_approved_io", self.isolation)
        if selected_case == "all":
            self.case("socket_creation_default_deny", lambda: self.denials("sockets", ["unix", "ipv4", "ipv6"]))
        if selected_case in {"all", "seccomp"}:
            self.case("invalid_operation_default_deny", lambda: self.denials("operations", ["connect", "ptrace", "bpf", "mount", "keyctl", "io_uring_setup", "setns"]))
            self.case("x32_benign_identity_query_terminated", self.x32)

    def run_mode(self, mode: str, *arguments: str, expected: str = "SUCCEEDED") -> tuple[str, dict[str, Any], bytes]:
        value = self.cli("submit", secrets.token_hex(16), "example", self.stage, "10000", "--", mode, *arguments)
        job = value.get("job_id")
        native.require(isinstance(job, str) and native.ID.fullmatch(job) is not None, "policy submit lacks actual job identity")
        self.jobs.add(job)
        self.record(job)
        self.terminal(job, expected)
        metadata, stdout, stderr = self.verify_result(job, expected)
        native.require(not self.group_names(), "policy job cgroup remains after terminal publication")
        native.require(metadata["stdout_truncated"] is False and metadata["stderr_truncated"] is False and stderr == b"", "policy probe has truncated streams or unexpected diagnostics")
        native.require(self.canary_bytes not in stdout + stderr and self.secret not in stdout + stderr
                       and self.injected_fd_canary not in stdout + stderr
                       and self.synthetic_home_bytes not in stdout + stderr,
                       "synthetic secret/canary leaked into streams")
        info = self.canary.lstat()
        native.require((info.st_dev, info.st_ino) == self.canary_identity and native.read_file(self.canary, 256, owner=True, mode=0o600) == self.canary_bytes, "owned host canary identity/content changed")
        if expected == "SUCCEEDED":
            native.require(metadata["exit_code"] == 0 and metadata["signal"] is None, "successful policy probe lacks normal exit")
        return job, metadata, stdout

    def isolation(self) -> dict[str, Any]:
        control_socket = str(self.state / "control.sock")
        native.require(self.synthetic_home_canary is not None, "synthetic home canary missing")
        job, metadata, stdout = self.run_mode("isolation", str(self.canary), str(self.synthetic_home_canary), control_socket)
        match = re.fullmatch(rb"isolation-ok fd_ceiling=([0-9]+) targets_checked=([0-9]+)\n", stdout)
        native.require(match is not None and 3 <= int(match[1]) <= 1048576 and int(match[2]) >= 12,
                       "guest did not complete full bounded FD/environment/filesystem/traversal checks")
        native.require(self.injected_fd is not None and int(match[1]) > self.injected_fd,
                       "guest FD ceiling did not cover the injected supervisor descriptor")
        native.require(len(metadata["artifacts"]) == 1 and metadata["artifacts"][0]["path"] == "approved.txt", "approved input/output produced wrong artifact inventory")
        output = native.read_file(self.state / "results" / job / "artifacts" / "approved.txt", 128, owner=True, mode=0o600)
        native.require(output == self.input_bytes and self.canary_bytes not in output and self.secret not in output and self.injected_fd_canary not in output, "approved output differs from actual staged bytes or leaked authority")
        # Confirm the injected pipe bytes were never read by the guest.
        observed_pipe = os.read(self.injected_fd, len(self.injected_fd_canary) + 16)
        native.require(observed_pipe == self.injected_fd_canary, "injected supervisor control-pipe canary was altered or consumed")
        return {"job_id": job, "fd_ceiling": int(match[1]), "targets_checked": int(match[2]),
                "synthetic_canary_unchanged": True, "approved_io_bytes": len(output),
                "injected_control_fd": self.injected_fd_provenance, "injected_pipe_unread": True}

    def cleanup(self) -> list[str]:
        errors = super().cleanup()
        if self.injected_fd is not None:
            try:
                os.close(self.injected_fd)
            except OSError as error:
                errors.append(f"injected control pipe close failed: {error}")
            self.injected_fd = None
        return errors

    def denials(self, mode: str, names: list[str]) -> dict[str, Any]:
        job, metadata, stdout = self.run_mode(mode)
        expected = b"".join(f"{name} result=-1 errno={errno.EPERM}\n".encode("ascii") for name in names)
        native.require(stdout == expected and metadata["artifacts"] == [], "forbidden operation did not report exact EPERM observations")
        return {"job_id": job, "operations": names, "errno": errno.EPERM}

    def x32(self) -> dict[str, Any]:
        job, metadata, stdout = self.run_mode("x32", expected="FAILED")
        native.require(stdout == b"before-x32-getpid\n" and metadata["exit_code"] is None and metadata["signal"] == signal.SIGSYS and metadata["artifacts"] == [], "x32 identity query lacks exact controlled SIGSYS termination")
        return {"job_id": job, "signal": signal.SIGSYS, "syscall": "x32 getpid"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for flag in ("bin-dir", "doctor", "fixture", "cgroup-root", "work"):
        parser.add_argument(f"--{flag}", required=True)
    parser.add_argument("--case", choices=("all", "isolation", "seccomp"), default="all",
                        help="all preserves the finite suite; scoped positives leave full acceptance controls open")
    args = parser.parse_args()
    def terminate(signum: int, _frame: Any) -> None:
        signal.signal(signum, signal.SIG_DFL)
        raise native.Failure("policy harness termination requested; reconciling only owned jobs")
    signal.signal(signal.SIGTERM, terminate)
    harness: PolicySuite | None = None
    code = 1
    try:
        harness = PolicySuite(args)
        harness.preflight()
        harness.exercise(args.case)
        code = 0
    except native.Blocked as error:
        native.emit("policy_security", "BLOCKED", reason=str(error)[:1024])
        code = 78
    except KeyboardInterrupt:
        native.emit("policy_security", "FAIL", reason="policy harness interrupted")
    except Exception as error:
        native.emit("policy_security", "FAIL", reason=f"{type(error).__name__}: {error}"[:1024])
    finally:
        if harness is not None:
            errors = harness.cleanup()
            if errors:
                native.emit("teardown", "FAIL", errors=errors[:16])
                code = 1
            elif harness.created_work:
                native.emit("teardown", "PASS", owned_children_reaped=True, owned_cgroups_remaining=0)
            if code == 0:
                native.emit("policy_security", "PASS", passed_cases=harness.passes, commands=harness.commands, captured_bytes=harness.captured, selected_case=args.case,
                            scope="AC-005/AC-007/AC-008 filesystem, env, injected-FD, and seccomp checks; mutation gate separate")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
