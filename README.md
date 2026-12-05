# HearthRun

HearthRun is an experimental local Linux runtime for operator-approved static executables. It stages bounded input, starts each job behind a kernel policy gate, and waits for cleanup before publishing checked artifacts.

**Status.** This is an audited experimental source release candidate for compatible disposable Linux x86-64 hosts. The Rust workspace builds on pinned Rust `1.99.1`, and the post-repair 30-check native suite, hardened security gate (`make security`), locked 6-mutant + meta-control campaign (`make mutation`), 1,000-schedule quiescence campaign, headless Chromium CDP report accessibility check, automated read-only adversarial review stage gate, and clean-checkout reproduction (`make clean-verify`) have passed on Linux x86-64 WSL2. Explicit open boundaries remain: testing on a separate genuinely unsupported Linux host (`HA-006` for `AC-003`), a full 5-seed post-fix B-06 RSS rerun (`AC-021`), and an independent human/cross-vendor security audit (`AC-024` automated review disclosed same-model correlation).

[Architecture](ARCHITECTURE.md) | [Acceptance](ACCEPTANCE_SPEC.md) | [Security](SECURITY.md) | [Evidence](VERIFICATION_REPORT.md) | [API](API.md)

## Why this exists

An exit code describes one process. HearthRun separately observes reaping, cgroup emptiness, checked artifact bytes and durable publication.

```mermaid
flowchart LR
  C[Local CLI] --> S[Supervisor: bounded queue and lifecycle]
  S --> G[Pre-exec policy barrier]
  G --> J[Approved native job in private namespaces and cgroup]
  J --> Q[Reaped launcher and empty cgroup]
  Q --> E[Descriptor-relative artifact checks]
  E --> R[Durably published result]
```

## Try what is implemented

Portable checks require Python 3.11+ and Make. Rust checks use the pinned toolchain. Native execution requires a compatible Linux x86-64 host and an operator-owned cgroup v2 jobs parent. [Host setup and teardown](OPERATIONS.md)

```bash
make tooling-test
make demo-offline
make doctor
```

The offline report at `.work/report.html` uses a fixture marked `NOT RUN`. `doctor` probes host operations and reports missing capabilities by name.

Rust source commands, after installing the pinned toolchain in a bounded development area:

```bash
make build
make fmt
make lint
make typecheck
make unit
```

`make integration-run`, `make security`, `make mutation`, and `make clean-verify` run the native integration, security, locked mutation, and clean-checkout reproduction gates with the operator prerequisites in the operations guide. [Verification scope and evidence](VERIFICATION_REPORT.md)

`make demo-run` generates the recorded demo report. [Demo walkthrough](docs/demo/README.md)

## Intended core

| Concern | Design contract |
|---|---|
| Admission | Four running jobs and sixteen queued, bounded FIFO |
| Authority | Same-UID owner-only Unix socket; operator-approved static x86-64 executables |
| Boundary | Namespaces, delegated cgroupv2, Landlock and architecture-checked seccomp |
| Completion | Reaped launcher, empty cgroup and recorded publication outcome |
| Artifacts | No export before quiescence; descriptor-relative checked regular files |
| Recovery | Explicit interrupted/unknown state; no automatic replay of uncertain work |

The 24 locked criteria define the release gate. [Limitations](LIMITATIONS.md)

## Repository map

`crates/` contains the domain, launcher, supervisor and CLI. `tools/doctor.c` probes required kernel operations. `scripts/` captures evidence and renders escaped reports. `tests/` holds portable and native checks, and `spec/` holds the locked acceptance contract.

Read [CONTRIBUTING.md](CONTRIBUTING.md), [VERIFICATION.md](VERIFICATION.md) and [OPERATIONS.md](OPERATIONS.md) before changing execution behavior. Original source and documentation are MIT-licensed. Third-party components retain their own licenses.
