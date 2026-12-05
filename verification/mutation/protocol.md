# HearthRun Native Mutation Protocol (AC-020)

This protocol defines the mandatory pass/fail/pass negative-control campaign for HearthRun's six critical containment, cleanup, and durability invariants required by locked acceptance criterion `AC-020` (`public/spec/acceptance.json`).

## Rules

1. **Isolated disposable copies only**: Every mutant runs on a fresh copy of the public product source tree inside an OS-bounded `noswap` tmpfs directory (`<= 12,000,000,000` bytes). The operator's working checkout is never modified by a mutant run.
2. **Exact single-invariant patch**: Each mutant applies an exact byte-matched source transformation (`count == 1`) that disables one specific invariant without causing a compilation error or unrelated panic.
3. **Pass / Fail / Pass sequence**:
   - **Baseline PASS**: Build and execute the target native test against the unmodified source copy and verify `exit_code == 0` with zero leaked owned cgroups.
   - **Mutated FAIL**: Apply the exact mutant patch, rebuild into an isolated target directory (never reusing the baseline binary), run the exact same native test, and verify BOTH `exit_code != 0` AND that the captured output matches the mutant's declared failure signature.
   - **Restored PASS**: Restore the exact original file bytes (verified by SHA-256 equality with the baseline copy), rebuild, re-run the exact same native test, and verify `exit_code == 0` and clean teardown.
4. **No weakened tests (AC-020 meta-control)**: The mutation runner includes a `--meta-control` mode that intentionally weakens a test assertion on a disposable copy, applies the matching mutant, and verifies that the mutation harness detects the surviving mutant and returns nonzero `FAIL`.
5. **Machine-captured provenance**: Every build and test invocation is recorded via `scripts/capture.py` with exact command argv, exit code, stdout/stderr SHA-256, and before/after source tree digest.

## Six Mandatory Critical Native Mutants

| Mutant ID | Criterion | Mutated Source | Broken Invariant | Locked Native Test | Expected Failure Signature |
|---|---|---|---|---|---|
| `barrier` | `AC-004` | `crates/launcher/src/main.rs` | Skip waiting for the authenticated `EXEC` gate (`wait_byte(&gate, until)`) in `guest()`, executing `/bin/task` before supervisor barrier release and cgroup-limit check. | `barrier_acceptance` (`tests/acceptance_locked/barrier.rs`) | Parked observation catches premature artifact/status/exit or missing parked member (`parked output directory contains an artifact`, `guest completion appeared before this test released EXEC`, `parked launcher`, `withheld EXEC produced`). |
| `descendant` | `AC-010` | `crates/launcher/src/cgroup.rs`, `crates/supervisor/src/lifecycle.rs` | Replace whole-group `cgroup.kill` + launcher `pidfd_send_signal` on stop with leader-only `SIGKILL` of a single guest PID, leaving detached `setsid`/double-fork descendants alive. | `tests/integration/scheduler.py --case cancel` (`tests/acceptance_locked/cancel.rs`) | Cancellation or wall-expiry fails before the 8-second fixture timeout (`terminal cleanup/result deadline expired`, `cleanup unresolved`, or `whole-group wall cleanup was not observed`). |
| `symlink` | `AC-013` | `crates/supervisor/src/artifacts.rs` | Follow symlinks in `walk()` by removing `SYMLINK_NOFOLLOW`, `OFlags::NOFOLLOW`, and `NO_SYMLINKS` when inspecting/opening artifacts. | `artifact_acceptance` (`tests/acceptance_locked/artifacts.rs`) | Symlink rejection tests fail (`unsafe or over-limit synthetic artifact tree was published`). |
| `terminal` | `AC-011` | `crates/supervisor/src/scheduler.rs` | Transition a stopping job directly through `EXPORTING` to terminal `CANCELLED` before verifying `job.native.quiescent()?` (`populated=0` and launcher reap). | `scheduler::terminal::delayed_cleanup_retains_slot_and_blocks_result` (`tests/acceptance_locked/terminal.rs`) | Delayed-cleanup test fails immediately (`terminal state reported before observed cleanup: populated`). |
| `policy` | `AC-008` | `crates/launcher/src/policy.rs` | Omit the `AUDIT_ARCH_X86_64` and `X32_SYSCALL_BIT` prefix checks from `prepare_seccomp()`. | `tests/security/policy.py --case seccomp` (`tests/acceptance_locked/seccomp.rs`) | Native x32 benign identity query is not terminated with `SIGSYS` (`x32 identity query lacks exact controlled SIGSYS termination` or unexpected exit state). |
| `publication` | `AC-016` | `crates/supervisor/src/artifacts.rs` | Discard the error returned by `fs::fsync(&self.results)` in `Publisher::publish` instead of propagating failure and freezing publication. | `artifacts::injected_faults::every_result_persistence_error_surfaces_without_a_receipt` (`tests/fault/publisher.rs`) | Fault-injection test fails (`result parent fsync did not reject publication`). |

## Invocation

```bash
HEARTHRUN_JOBS=ABS_EMPTY_OWNED_JOBS_PARENT \
HEARTHRUN_ARTIFACT_TEST_ROOT=ABS_CAPPED_ARTIFACTS_TMPFS \
HEARTHRUN_MUTATION_WORK=ABS_NEW_WORK_ON_BOUNDED_TMPFS \
HEARTHRUN_DOCTOR=ABS_EXISTING_DOCTOR \
HEARTHRUN_TOOLCHAIN_BIN=ABS_RUST_TOOLCHAIN_BIN \
HEARTHRUN_NATIVE_CC="ABS_ZIG_OR_MUSL_CC" \
python3 -B scripts/mutation_gate.py
```

Missing prerequisites or an unsupported host exit with code `78` (`BLOCKED`) and emit structured JSON without executing any mutation.
