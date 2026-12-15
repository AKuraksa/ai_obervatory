# Milestone 01 review and traceability

Scope is an isolated single-organization synthetic experiment. The design snapshot is immutable. Checks below are targets. See milestone-01 for measured outcomes.

| Owner requirement and conflict | Decision | Check or later gate | Remaining exposure |
|---|---|---|---|
| Preserve the baseline | No legacy access, reuse, promotion or migration. BASELINE lists different VM and stored manifest, browser and release digests despite a matching MSI. Cause unknown | Verify 14 hashes, 18 model tests, 50 scenarios. R01 independent reconciliation later | Unsigned snapshot, no build identity proof |
| Content minimization and meaningful evidence | Closed numeric contract 4/1 and signed service subset per scope. No adapters | M01 cross-runtime corpus, sentinels, S03–04. B,W,U,I later | Signatures cannot prove observations or prevent intentional signaling |
| No controller | Fixed loopback TLS, pass-through edge, pinned CA and receipt key, one exact response, bounded time and capacity | M01 hostile TLS and reply fixtures S01–02 | Traffic analysis, delay, denial and compromised verifier remain |
| Authorization before coverage | Offline synthetic grants, one fresh public key per generation. Withdrawal purges locally even during backlog. Server revocation and client withdrawal are different events | M01 K03 and T04 races. K01–02 real commissioning later | A committed send cannot be recalled. No guaranteed recovery after scope loss |
| Survive ambiguous delivery | SQLite WAL FULL, atomic seal and lease, cursor with last digest in real PostgreSQL, commit before ACK | M01 T01–04 crash, race, replay, horizon and lost ACK tests | Single disk, rollback, bad clocks and key loss |
| Nine dates vs live reports | Observation day closes D+9, deletion D+30 gives 21 full closed days. No provisional release. Arrival day alone could close next day with deletion by arrival+22, distorting outages. Never offer both | M01 D01–02 two days, expiry, grants. Owner decision before D+39 | Retention applies logically. Backup and physical erasure require separate tests |
| Group reports vs asset labels | Count distinct keys within each exact cell, erase witnesses at five or closure. Separate report login, static local HTML, no inventory, secondary totals, exports or filters | M01 4×3 suppressed, 5×3 visible once, singleton hidden. D01–03 later independent review | Profiles are not people. Collusion and auxiliary knowledge |
| Simplicity and performance | Direct transactions, bounded workers, four opportunities, independent collection, virtual recovery spread. No broker, fast mode or fleet UI | M01 real 500-key smoke, 100k analytical only. P01–03 later | Hot cells, NAT fairness and cold TLS |
| Reproducible open development | Locked Rust, isolated disposable cluster, English documentation, synthetic data only | M01 clean demo and verification. R, O and G later | Packaging, licensing, restore, governance and independent review remain open |

The Python grammar checks equality of version and registry without requiring integer types. Empty arrays cannot equal these constants, and the byte alphabet already excludes booleans and floats. No exploitable broader wire grammar follows from that comparison. The model accepts full vocabulary without a grant subset, permits time reversal after reading publication, uses a public witness key and conflates unknown delivery with loss. Its compact capacity column is an upper bound under coalescing, not a minimum frame count. A sequence gap is legal after expiry. Reusing an old identity or a day secret after a reset is unsafe.

The smallest path uses one isolated test coordinator, separate pass-through, verifier and reader processes, and PostgreSQL grants. The coordinator is privileged test infrastructure. No shared-host compromise guarantee. Review exact bytes in [WIRE](milestone-01/WIRE.md).


## Completion map

| Milestone scope | Exercised path | Result and open condition |
|---|---|---|
| Reference integrity | lab.py reference | 14 hashes, 18 tests, 50 scenarios reproduced |
| Exact vocabulary and signing | contract.rs and tests/ | 27 shared cases, registry cardinality, RFC and OpenSSL vectors passed. No independent full implementation review |
| Sender, replay, recovery and withdrawal | queue.rs, sender.rs, lab/checks.rs | Real SQLite reopen, deadlines, virtual outage and loss accounting passed. Hardware loss and interruption during network writes remain open |
| HTTPS and hostile responses | admission.rs, transport.rs, verifier.rs | Live loopback with temporary CA, separate processes and fourteen negative fixtures passed. No privileged containment or rollover evidence |
| Atomic apply and reader grants | migrations/001.sql, store.rs, lab/checks.rs | Real PostgreSQL roles, blocked-writer races, lost confirmations, conflicts and expiry passed. Power loss and restore remain open |
| Closed report | report.rs and lab/main.rs | Two observation days, exact suppression and sum, retention and HTML assertions passed. No browser accessibility or independent inference review |
| Bounded measurement | lab/scale.rs | Real 500-key smoke passed under accelerated timing. No larger measured fleet, dedicated VM or soak |
| Reproduction and release | windows.cmd, windows.py, lab.py | Fresh output build, demo and verification passed on Windows. Executable digests differed. No signed release or guest qualification |

The [execution record](milestone-01/EVIDENCE.md) and [full 31-case ledger](milestone-01/acceptance.json) distinguish the milestone checks from product acceptance.