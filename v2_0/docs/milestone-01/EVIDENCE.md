# Execution record · 15 December 2026

**Engineering decision: GO for independent isolated review and synthetic hardening only.** No approval for endpoint work, a real-user pilot, distribution or production. The demonstration met its narrow acceptance objective. [Full acceptance ledger](acceptance.json) retains all 31 design cases. Only T02 is fully exercised at the defined product boundary. A blocked or unrun gate is not a pass.

## Environment and commands

Windows x64 build 26200, Intel64 family 6 model 94 stepping 3, four logical processors available. Shared development host. Rust 1.94.0 GNU, WinLibs GCC 16.2.0, Python 3.13.9, PostgreSQL 17.7 from the EDB portable ZIP, SQLite 3.51.1 via bundled rusqlite. A pinned classical ring provider handled TLS 1.3. No Docker, guest VM, system services, external database, browser or real sensors. Local dependencies were downloaded separately. Test processes ran with a normal Windows account outside the nested sandbox because PostgreSQL restricted token creation failed there with error 87. No elevation or machine policy changes.

| UTC interval | Command or check | Outcome |
|---|---|---|
| Preparation | windows.cmd prepare | Successful using the already downloaded archives and populated offline package cache. Cold network downloads were done separately |
| 11:07:04–11:09:31 | windows.cmd verify | PASS. Reference, lint, locked tests and real integration including smoke. A separate clean compilation overlapped this run |
| 11:09:56–11:10:14 | windows.cmd demo | PASS. One standalone local HTML report, server stopped |
| Separate initially empty Cargo target | cargo build --locked --offline --release --bins | PASS in 3 min 27 s. Same host, compiler and source cache |
| 11:10:26–11:11:29 | python -B lab.py verify with the clean target and offline dependency cache | PASS. Fresh cluster and scratch directory. Primary measurement below |

The wrappers execute the exact commands in [lab.py](../../lab.py). Source inputs and both executable hash sets are recorded in [SHA256SUMS](SHA256SUMS) and [builds.json](builds.json). Each executable digest differed between build directories. Functional behavior reproduced. No claim of bitwise reproducibility or independently signed provenance. The source manifest uses the exact bytes stored here. Keep LF/CRLF unchanged when checking hashes. The lab identifier is the digest of the unsigned evidence manifest, with no release-signature meaning.

## Observations by boundary

| Check | Expected and observed | Classification |
|---|---|---|
| Snapshot | 14/14 hashes, 18/18 Python tests, 50/50 planning rows plus all jitter output matched | Offline reference only |
| Contract | All 27 common vectors agreed. Six Rust unit tests passed, including finite registry counts of 1,920 browser and 23 native cells, parser limits, signature and scope failures, RFC 7515 and independent OpenSSL 4.1.0 examples | In-process Rust tests and independent Python/OpenSSL fixture |
| Build | cargo fmt --all -- --check, cargo clippy --locked --release --all-targets -- -D warnings, cargo test --locked --release and locked binary build succeeded | Local build quality. No external vulnerability or provenance audit |
| Admission | A real Rust TLS stream through a separate pass-through process reached the verifier. Both fsync and full_page_writes were on, with synchronous commit | Live local integration |
| Closure | Day 20000 held 12 after an identical retry and four temporary witnesses. Zero rows published. Day 20001 was empty before closure. One eligible row of 15 after closure, no seven-count singleton, no additional total. No staging or witnesses remained. Repeated closure unchanged. At age 29 the row remained, at 30 it disappeared | PostgreSQL, separate reader process and fixed HTML assertions |
| Crash boundaries | Before commit exit 41 left 12. After commit exit 42 left 15 with three pending. A new process opened SQLite, verified the replay ACK and exited 43 before deletion. Another reopen preserved the same bytes and attempt count. Final valid retry cleared the queue and total stayed 15 | Controlled real process termination. No interruption of storage hardware |
| Races | Both concurrent identical submissions obtained valid receipts with one effect. At one sequence either 5 or 7 could win, exactly one did. The winner replayed. The loser and previous sequence failed. A new sequence by the same key left one witness. Revocation and closure races required observable PostgreSQL lock contention via pg_blocking_pids. Late requests failed | Real concurrent HTTPS and SQL |
| Permissions | Verifier and reader each received SQLSTATE 42501 for nine denied operations including a join, staging, witnesses, released base table, role change and DDL. Reader could select the single closed row. Verifier could not read the view. Publisher could not read membership | Actual login roles |
| Hostile peer | Fourteen controlled responses and TLS failures retained the exact frame. Covered invalid CA, wrong IP SAN, redirect, missing and forged 204, 200 body, 202, 429, 503, oversized reply, timeout, stale receipt, extra body and duplicate response. No redirect handler or alternative destination in sender code | Real loopback TLS with a synthetic responder. No OS packet or syscall audit |
| Negative input | Wrong method, trailing bytes, bad proof, altered and oversized frames, signed zero and 1,001 increments and eight synthetic sentinel categories left staging empty. No sentinel found in the checked canonical request, owned top-level queue files and log, sampled SQL rows, generated report or captured lab output | Bounded content scans. No inspection of physical database pages, memory, deleted files, platform logs, derivatives or backups |
| Offline | Five virtual outages of 1, 12, 24, 72 and 168 hours from 23:30, one sample per five minutes. Respectively 12, 144, 288, 864 and 2,016 mutable counts plus one reserved frame survived reopen. Four opportunities per day. D+9 retired five known unsent counts and one uncertain reservation in each fixture. Sequence advanced. Backward clock rejected | Virtual time, real SQLite. No week-long network test |
| Withdrawal and limits | Missing grant refused. Expired authorization purged five unsent counts. Wrong service denied. Of 1,007 increments, seven clipped. Withdrawal after reservation marked 1,000 uncertain, two deliberately purged and zero remaining. Reserved send rejected. Client classification is conservative even where the harness knows no send occurred | SQLite policy and lease fixture |
| Ambiguous expiry | The independent SQL oracle saw 11 committed increments before an ACK was deliberately withheld from the queue. The client later retired 11 unknown. A higher sequence with two new increments succeeded. The 11 are not counted as lost or replayed | Real HTTPS and PostgreSQL, controlled ACK loss |

## Bounded PostgreSQL smoke

Ten separate warm-up keys sent one click each. The 500 measured keys each queued one 50-count hot visit cell over a modeled 12-hour outage at 100/day. A fresh SQLite file was reopened for each key. The 600-second spread determined ordering, with all waiting compressed. Four workers drained as fast as possible. Five additional duplicate requests used the exact signed packets. A concurrent reader repeatedly queried the projection. No ongoing ordinary traffic stream. The measured interval starts after backlog preparation. Per-send latency runs from queue reservation to verified ACK and local deletion. It excludes initial sealing, file reopen and extra duplicate requests. Percentiles use nearest ranks of 500 observations. No data was sampled from real users.

| Final source runs | p50 ms | p95 ms | p99 ms | Drain s | Reader queries | WAL distance bytes |
|---|---:|---:|---:|---:|---:|---:|
| Windows wrapper with concurrent build | 23.699 | 42.663 | 127.122 | 6.265 | 239 | 268,408 |
| Clean target, primary | 19.176 | 34.381 | 48.296 | 4.529 | 169 | 270,264 |

In each case 505 measured HTTPS requests yielded 500 unique rows, 25,000 summed increments, five duplicate requests, zero extra increments, zero measured loss and zero remaining backlog. The published visit cell equaled 25,000. The 500 main SQLite files occupied 10,240,000 bytes after close, excluding peak journals. WAL distance is the cluster insert-LSN difference during the drain. Earlier development runs yielded p50/p95/p99 of 20.406/35.174/48.807 ms and 19.130/31.547/44.278 ms. They used earlier source revisions and are excluded from the final sample.

No dedicated 2-vCPU/2-GiB VM, 24-hour soak, disk-latency, per-process CPU/RSS series, lock-wait distribution or high-availability tests. No measured fleet limit. The 100,000-key case is arithmetic only. At 100/day and 12 h the modeled backlog is five million increments and at most 200,000 frames in the planning envelope. No measured case justifies adding a broker.

## Failures found during development

The initial Python aliases were unusable. The portable interpreter required explicit model path setup. Earlier LLVM/MinGW trials failed at linking and one executable failed at startup. A GNU toolchain and a space-free compiler and output path resolved the observed failures. An initial OpenSSL invocation did not support the requested standard-input key mode. The generator now confines its short-lived keys to a temporary directory. Missing unsigned-integer SQLite bindings and an outdated TLS builder call were corrected before qualification. The initial sandbox PostgreSQL attempt did not start a server. None of these attempts count as integration successes.

Remaining gates include independent security and privacy review, service identities, OS-protected keys, actual installer and policy lifecycle, certificate rollover, physical persistence and restoration, containment against privileged compromise, accessible guest UI testing, host isolation and sustained pressure. See [decisions](DECISIONS.md) and [acceptance results](acceptance.json).
