# Independent Adversarial Review Contract (AC-024)

This document specifies HearthRun's locked independent verification review protocol (`AC-024`, parent requirement `NFR-003`).

## Core Invariants

1. **Read-only isolation before repair**: An independent read-only verifier receives the canonical specifications (`spec/acceptance.json`, `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `API.md`), product source, tests, fixtures, and machine-captured verification evidence before any post-review repair is integrated.
2. **Findings-before-repair ordering**: Initial findings must be recorded verbatim with exact source-tree SHA-256 and UTC timestamp before any remediation commit or file edit occurs. Omitting the initial findings stage fails the review stage gate (`AC-024` negative control).
3. **Adversarial objective**: The reviewer explicitly attempts to falsify containment, cleanup, durability, bounded-resource, negative-control, and evidence-integrity claims rather than summarizing implementation prose.
4. **Separate remediation and re-verification**: Every validated `CRITICAL`, `HIGH`, or `MEDIUM` finding is repaired in a separate write phase, accompanied by regression tests and re-execution of affected verification and mutation gates.
5. **Model and independence disclosure**: Same-family or same-model review correlation is disclosed explicitly whenever the independent read-only verifier shares a model family with the implementation agent; same-model review is never misrepresented as independent human or cross-vendor security audit.

## Severity Classification

- **CRITICAL**: Containment bypass, privilege/FD/secret leak, premature terminal/export before cleanup, silent durability loss, or fabricated/weakened acceptance evidence.
- **HIGH**: Missing locked invariant enforcement, broken fail-closed boundary, unhandled error/panic path, or inaccurate negative control.
- **MEDIUM**: Edge-case boundary weakness, incomplete test assertion, misleading documentation/evidence scope, or resource accounting gap.
- **LOW / INFO**: Hardening opportunities, maintainability notes, or explicit non-blocking limitations.

## Stage-Gate Record

The review findings-before-repair record, stage-gate omission negative control, and post-repair disposition summary are archived with exact source SHA-256 bindings and summarized in `VERIFICATION_REPORT.md` and `CLAIMS_EVIDENCE.md`.

### Observed Stage-Gate Execution (2026-12-05)

- **Reviewer isolation & model disclosure**: Executed by a strictly read-only adversarial verifier subagent (zero file writes/edits/deletions) pinned to an explicit non-Astra model (`Gemini 4 Neon (XHigh)`), sharing the same model family as the implementation agent. This satisfies the automated isolated read-only findings-before-repair stage gate, **not** an independent human or cross-vendor security audit; correlated blind spots remain possible.
- **Stage 1 (`findings`, preserved initial, read-only)**: Audited pre-repair source digest `8c974554902eb1aa3ea3b3bf94d692cc86ae872e8a47796e0a379550147a6e95`. Produced 6 `HIGH`, 3 `MEDIUM`, 2 `LOW`, and 1 `INFO` findings (including Finding 3: `Scheduler::submit` destructively evicting committed result #1 before `Store::write` checked `MAX_RECORDS` / metadata byte budgets).
- **Stage 2 (`repair`)**: Fixed Findings 1–11 across `store.rs`, `scheduler.rs`, `staging.rs`, `protocol.rs`, `task.c`, `network_probe.c`, `barrier.rs`, `streams.rs`, `security_gate.py`, `mutation_gate.py`, `public_audit.py`, `reproduce.py`, `Makefile`, and tests (`post-repair code digest: bfc39991e152c97a2bd7e2d2eaa0ce958e0812f6ff8c0e52e1414d46f136f19e`). Captured authentic before/after Finding 3 regression pair: `20261205T201810-268ec5578345` (`FAIL`, exit 101) -> `20261205T202654-e8b7a6a68a42` (`PASS`, exit 0).
- **Stage 3 (`followup`, read-only)**: Same read-only verifier audited all repaired files and fresh post-repair captures (30/30 native suite, hardened 6-mutant + 3-stage meta-control `AC-020`, repaired `AC-014` negative control + 1,000-schedule campaign, Chromium CDP browser proof) and verified Findings 1–11 closed with zero regressions (`GO` for clean export and reproduction).
- **Automated stage-gate validation & negative control**:
  - Positive (`findings -> repair -> followup` + before/after captures): `20261205T205947-5536f66d6c66` (`PASS`, exit 0, `problems: []`).
  - Negative control (omitting initial `findings` stage): `20261205T205948-0338224443e5` (`FAIL`, exit 1, `problems: ["STAGE_ORDER"]`).
