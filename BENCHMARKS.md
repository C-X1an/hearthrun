# Benchmarks

The bounded release build completed 36,750 scheduled observations on Linux x86-64 WSL2 with zero failed rows. The run includes warmups, the direct empty-process reference and real native jobs. The analyzer verified the schedule, retained result bytes, digests and teardown. This profile measures client-observed submit-to-terminal latency. [Captured benchmark summary](verification/benchmark-observed.json)

| Empty-job setting | Timed native rows | Native p50 | Native p95 | Native p99 |
|---|---:|---:|---:|---:|
| Concurrency 1 | 5,000 | 59.36 ms | 76.22 ms | 84.23 ms |
| Concurrency 2 | 5,000 | 67.91 ms | 93.82 ms | 114.74 ms |
| Concurrency 4 | 5,000 | 71.14 ms | 124.80 ms | 161.06 ms |

The integer transformation ran five seeds across 16 KiB, 1 MiB and 8 MiB inputs at concurrency settings 1, 2 and 4. At concurrency 4, the 8 MiB workload had a p95 of 213.22 ms across 500 measured jobs. It used the approved C count/sum fixture and verified bytes against an independent Python oracle. The direct empty-process reference excludes Unix-socket admission, guest isolation and publication. [Benchmark protocol](benchmarks/protocol.md)

## Rust B-02

The Rust aggregation core with a fixed C framing and I/O entry point completed 3,900 scheduled rows with zero failed samples. The matrix included 900 warmups and 3,000 measured jobs over five seeds. Each native result matched the independent Python count, sum, min and max. The table uses client-observed submit-to-terminal latency. [Captured Rust B-02 evidence](verification/benchmark-rust-b02-observed.json)

| Input | Concurrency | Measured jobs | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| 16 KiB | 1 | 500 | 63.75 ms | 80.42 ms | 89.39 ms |
| 16 KiB | 4 | 500 | 84.61 ms | 146.80 ms | 183.33 ms |
| 1 MiB | 1 | 500 | 65.25 ms | 84.26 ms | 90.96 ms |
| 1 MiB | 4 | 500 | 89.31 ms | 150.17 ms | 189.24 ms |
| 8 MiB | 1 | 500 | 85.04 ms | 105.38 ms | 114.31 ms |
| 8 MiB | 4 | 500 | 155.86 ms | 245.57 ms | 269.64 ms |

The first full C run hit the bounded filesystem limit. The rerun compacted each successful shard after teardown and kept every raw attempt in its analysis population. Both standalone Rust binaries exited with signal 11 during native warmup. The completed Rust measurements use the linked architecture described above. Full AC-021 remains open. [Benchmark protocol](benchmarks/protocol.md)

### Instrumented Rust B-02

A separate native run with the opt-in observer completed 3,900 rows. It recorded 900 warmups and 3,000 measured jobs with zero failures, successful teardown and zero trace loss. Independent replay verified all result aggregates and the observer measurements. [Captured instrumented evidence](verification/benchmark-execution-telemetry-observed.json)

| Input | Configured concurrency | Measured jobs | Observer p50 | Observer p95 | Observer p99 |
|---|---:|---:|---:|---:|---:|
| 16 KiB | 1 | 500 | 7.317 ms | 12.751 ms | 17.018 ms |
| 16 KiB | 4 | 500 | 43.715 ms | 80.926 ms | 100.484 ms |
| 1 MiB | 1 | 500 | 13.554 ms | 22.326 ms | 28.209 ms |
| 1 MiB | 4 | 500 | 47.667 ms | 93.735 ms | 121.200 ms |
| 8 MiB | 1 | 500 | 76.090 ms | 134.173 ms | 173.908 ms |
| 8 MiB | 4 | 500 | 86.425 ms | 152.802 ms | 179.064 ms |

The interval starts immediately before the trusted gate send and ends when the supervisor receives the authenticated exit. It includes IPC, execution setup, namespace-init and descendant waits, and supervisor polling. CPU deltas span the pre-gate and quiescent snapshots of the owned cgroup. Lifetime CPU and memory peak include trusted leaf activity. Configured concurrency specifies wave width. Nearest-rank p99 is exploratory with 500 rows per group.

The first smoke completed zero rows after rejecting fractional load averages in its internal environment reader. A later full attempt stopped after 650 successful source observations when the mandatory OOM probe timed out. Those 650 observations and 3,250 unrun rows remain a separate incomplete population.

An offline control removed the one slowest measured row from a disposable copy while keeping all 3,900 original attempts. The analyzer rejected the missing sample. Restoring the exact bytes reproduced both derived outputs and the original trace identity. [Captured omission control](verification/benchmark-execution-omission-observed.json)

### Guest lifetime accounting smoke

An opt-in `guest-rusage-verification` build ran one approved native summary job. It verified count 4, sum 16, exit 0 and a complete trace with four events and zero lost. The selected child recorded 1,221 µs of user CPU, 0 µs of system CPU and 1,511,424 bytes of maximum RSS. CPU covers the selected child's lifetime, including trusted pre-exec work and Linux-accounted descendants. RSS is the Linux `wait4` high-water mark. [Captured smoke evidence](verification/tasks/T-080.json)

Three additional fixed native cases observed a selected exit 23, a selected SIGILL and a selected parent that exited successfully before its child was adopted by namespace init. The adopted child observed parent PID 1 and exited 47. HearthRun retained the selected parent's exit zero. All three cases verified their durable results, API schema, retry identity and cleanup. Their separate trace contained 12 events with zero lost. [Captured lifecycle evidence](verification/tasks/T-080.json)

### Kernel execution timing smoke

A separate approved native summary measured 71,086 ns from Linux `sched_process_exec` to its matched `sched_process_exit` on `CLOCK_MONOTONIC`. The cgroup-scoped collector covered all 20 online CPUs and recorded one exec, three scope exits and zero losses. The durable result verified count 4 and sum 16, and teardown found an empty job cgroup. This is one fixed summary observation. [Captured clock evidence](verification/tasks/T-080.json)

A separate native Rust smoke verified five results on the same seeded 16 KiB input, with one request in the first collector window and four in the second. The five matched kernel execution intervals ranged from 92,071 to 144,037 ns. Each job also had authenticated selected-child `wait4` counters. Both windows captured all 20 online CPUs with zero losses, and teardown found no owned job groups. The observed peak execution overlap was one in each window. These fixed observations sit outside the scheduled populations. [Captured Rust wave evidence](verification/tasks/T-080.json)

### Scheduled Rust kernel timing and wait4

The separate opt-in release completed 900 warmups and 3,000 measured jobs across five seeds. Replay verified all 3,900 results and 2,460 collector windows across 60 shards, with zero failed or unrun jobs and zero kernel or observer loss. The collector covered 20 online CPUs. Replay checked 98,400 per-CPU event counters, 3,900 selected guest execs, eight trusted launcher execs and 11,700 scoped exits. Teardown found no owned job groups. [Captured scheduled evidence](verification/tasks/T-080.json)

| Input | Submission width | Measured jobs | Kernel p50 / p95 / p99 | Submit-to-terminal p50 / p95 / p99 |
|---|---:|---:|---:|---:|
| 16 KiB | 1 | 500 | 0.087 / 0.135 / 0.264 ms | 65.590 / 84.388 / 93.130 ms |
| 16 KiB | 4 | 500 | 0.081 / 0.123 / 0.220 ms | 87.647 / 140.028 / 174.472 ms |
| 1 MiB | 1 | 500 | 2.103 / 3.084 / 5.907 ms | 66.901 / 85.968 / 95.139 ms |
| 1 MiB | 4 | 500 | 2.103 / 2.727 / 3.330 ms | 93.506 / 186.967 / 204.973 ms |
| 8 MiB | 1 | 500 | 16.383 / 19.720 / 25.335 ms | 89.859 / 109.169 / 126.157 ms |
| 8 MiB | 4 | 500 | 16.696 / 20.029 / 24.115 ms | 155.833 / 235.001 / 256.800 ms |

Kernel timing measures selected guest exec through its matched kernel exit. The client interval includes admission and result publication. Each verified job has selected-child `wait4` CPU and high-water RSS plus separate cgroup CPU and memory accounting. Width-four submission produced peak execution overlap of one in 506 windows and two in four windows.

Three earlier kernel-clock schedule attempts exited nonzero. They remain separate from the measured population. Full AC-021 remains open, including the unexplained late supervisor RSS growth in B-06.

## Native cancellation

The completed B-03 campaign verified 3,000 cancellations across five seeds, with 500 observations per workload and concurrency setting. The harness waited for real fixture readiness, then checked launcher reaping, cgroup emptiness, and the terminal record. Output rows also verified bytes written after readiness. [Captured B-03 evidence](verification/benchmark-cancellation-observed.json)

| Workload | Concurrency | Cancellations | Client-to-cleanup p95 | Observed cleanup-pending jobs |
|---|---:|---:|---:|---:|
| CPU spin | 1 | 500 | 12.04 ms | 258 |
| CPU spin | 4 | 500 | 47.53 ms | 59 |
| Detached descendants | 1 | 500 | 12.19 ms | 258 |
| Detached descendants | 4 | 500 | 46.54 ms | 69 |
| Output | 1 | 500 | 11.80 ms | 111 |
| Output | 4 | 500 | 46.48 ms | 58 |

These are client-observed intervals on the measured host. The earlier full attempt stopped on a denied descriptor observation. Its failed and unrun rows remain in the private archive. The verified rerun counted denied observations and required a positive readiness witness within the same deadline.

The separate instrumented run passed 3,000 cases across 50 shards. It measured from complete authenticated cancel receipt to the start of the owned `cgroup.kill` write and to client-observed cleanup on the same monotonic clock. Each workload and concurrency pair contributed 500 samples. [Instrumented B-03 evidence](verification/benchmark-cancellation-exact-observed.json)

| Workload | Concurrency | Receipt to write start p95 | Receipt to observed cleanup p95 |
|---|---:|---:|---:|
| Detached | 1 | 3.21 ms | 9.29 ms |
| Detached | 4 | 4.83 ms | 52.17 ms |
| Output | 1 | 3.23 ms | 8.73 ms |
| Output | 4 | 4.04 ms | 42.99 ms |
| Spin | 1 | 3.22 ms | 9.42 ms |
| Spin | 4 | 5.06 ms | 49.19 ms |

The write timestamps bracket a userspace call. That call and the later observed cleanup have separate recorded clocks. The first instrumented full attempt retained 1,200 passes and 1,800 unrun rows after the startup harness hit a socket metadata refusal. It remains separate from the successful full run and the ordinary client-observed run.

## Native resource limits and admission

The repaired B-04 campaign passed 30 trials each for memory, PIDs, CPU and admission. The CPU windows ranged from 10.251 to 10.270 seconds at 0.996 to 1.004 cores, with throttling counters advancing in every window. Kernel OOM-kill counts advanced in all 30 memory trials and PID-limit events advanced in all 30 PID trials. Every admission trial held four active jobs and sixteen queued jobs, refused the next request with `QUEUE_FULL`, and verified queued starts in order. [Captured B-04 evidence](verification/benchmark-capacity-observed.json)

Across 3,468 supervisor samples, observed RSS ranged from 3,215,360 to 5,607,424 bytes and descriptor counts ranged from 11 to 44. These samples cover the named supervisor processes. The first full campaign preserved 14 passes, one cleanup failure and 105 unrun trials. The repaired campaign is a separate complete run.

## Native crash recovery

The deterministic suite passed twelve native crash checkpoints with a production restart and independent recovery observations. The sixth seeded B-05 campaign passed all 1,200 scheduled cases across twelve cuts. Replay verified all 100 selected pre-RUNNING readiness handoffs, all 1,200 case archives and an unchanged private observer mount table. [Captured B-05 evidence](verification/benchmark-recovery-observed.json)

| Attempt | Pass | Fail | Blocked | Unrun | Stop condition |
|---|---:|---:|---:|---:|---|
| 1 | 82 | 0 | 1 | 1,117 | A recorded zombie was reaped before its descriptor and mount observation. |
| 2 | 42 | 0 | 1 | 1,157 | A new live member appeared when the membership bracket closed. |
| 3 | 73 | 1 | 0 | 1,126 | The observer's mount table digest changed with no owned mount rows remaining. |
| 4 | 794 | 0 | 1 | 405 | A numeric cgroup member disappeared before the observer could pin its identity. |
| 5 | 3 | 1 | 0 | 1,196 | The restart harness probed a stale socket and the client refused the changing identity. |
| 6 | 1,200 | 0 | 0 | 0 | All cases completed with the reviewed startup wait and test-only readiness handoff. |

Attempt 4 had a kill-to-recovery median of 432.68 ms, p95 of 542.35 ms and p99 of 580.85 ms across its 794 passes. Attempt 6 measured 460.22 ms, 583.87 ms and 656.29 ms across all 1,200 cases. The six attempts reuse the same seeded schedule and stay separate. Each measures recovery after killing the supervisor process. Abrupt power loss and the remainder of AC-021 stay open.

## Native lifecycle retention

The complete B-06 run passed 5,000 jobs in five seeds, with one uninterrupted supervisor per seed and 250 four-job waves each. The final check for each seed found 100 retained bundles totaling 27,983,460 bytes, 900 eviction markers and all 1,000 request identities. Teardown found zero owned cgroups. The accepted fixture pauses for 1.5 seconds and rotates five fixed outputs. [Captured B-06 evidence](verification/benchmark-retention-observed.json)

| Measurement | Across the five seeds |
|---|---:|
| Observed supervisor peak RSS | 18,055,168–18,137,088 bytes |
| Open supervisor FDs at idle wave samples | 11 |
| Late retained result bytes per completed job | 0 |
| Late catalog and job-record bytes per completed job | 1,370 |
| Late RSS slope | 12,623–12,875 bytes per completed job |

The late fits use the 126 idle snapshots from jobs 500 through 1,000 in each seed. Positive RSS slopes need further investigation. The measurement does not distinguish live metadata from allocator retention. The first two full attempts stopped before the concurrency observations could be confirmed, and their failed and unrun rows remain preserved. The accepted run uses the durable RUNNING record and samples the same four populated groups before and after a common timestamp.

### Opt-in residency diagnosis

A separate campaign passed 5,000 jobs and all five seed teardowns. Archive replay verified all jobs and 20 idle residency checkpoints at 0, 100, 500 and 1,000 jobs, using the same owned supervisor identity before and after each read. [Captured residency evidence](verification/benchmark-retention-residency-observed.json)

From jobs 500 to 1,000, anonymous RSS grew by 6,119,424–6,553,600 bytes per seed. Shared-memory RSS stayed flat. File RSS decreased by 4,096 bytes in one seed and stayed flat in the other four. Rollup anonymous and private-dirty deltas agreed with the anonymous status deltas. The 126-snapshot late RSS fits remained positive at 12,382–12,951 bytes per job.

The status and rollup values are sequential kernel observations. They locate the new increase in anonymous residency and leave live-object, allocator and other ownership attribution open. An earlier interrupted diagnostic campaign preserved 4,000 passing jobs, 1,000 unrun jobs and 16 matched checkpoints. The completed campaign is a separate population. AC-021 remains partial.

### Post-fix event-ring pruning measurement (Seed 0)

After switching `Scheduler` event rings to compact typed entries and pruning evicted terminal jobs' event rings on result eviction (`Scheduler::prune_evicted_events`), a release-build B-06 measurement (`20261205T194418-972a7bac0e3e`, preceded by a passing 16-job `b06-smoke` `20261205T194411-d0fd5143bc9f`) completed all 1,000 jobs of Seed 0 before graceful `SIGTERM` stop during Seed 1 (1,900/5,000 jobs executed; Seeds 2–4 unrun; clean zero-cgroup teardown):

| Measurement (Seed 0, 1,000 jobs) | R21 5-seed baseline | Post-fix Seed 0 (`20261205T194418-972a7bac0e3e`) |
|---|---:|---:|
| Observed supervisor peak `VmHWM` / RSS | 18,055,168–18,137,088 bytes | 9,125,888 bytes (~8.7 MiB, -50%) |
| Late `VmRSS` slope (jobs 500–1,000) | 12,623–12,875 bytes/job | +3,953.87 bytes/job (-68.6%) |
| Late open FD slope | 0 | 0 |
| Late retained result bytes slope | 0 | 0 |
| Owned cgroups remaining at teardown | 0 | 0 |

The remaining `+3,953.87 B/job` linear growth up to job 1,000 is bounded by the v1 `MAX_RECORDS = 1,024` durable identity ceiling (`Scheduler.records`, `Retention.confirmed`, and `Store::checked_inventory()` re-reading active record metadata on lookup/write). This single-seed observation does not replace a full post-fix 5-seed B-06 campaign; `AC-021` remains partial until a full 5-seed post-fix run and cross-host matrix are executed.
