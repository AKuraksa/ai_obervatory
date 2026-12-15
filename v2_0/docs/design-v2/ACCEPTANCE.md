# Traceability, test design and release gates

The following 31 cases are proposals. **All product and VM cases are NOT RUN for 2.0.** The offline math and model are separate. A test is not a pass unless the named artifact, configuration and relevant observation boundary were actually exercised. Stop if scope, proof, loss accounting or privacy breaks. Use synthetic identities, disposable environments and approved tools. Never test private browsing content or real user files.

## Traceability

| Requirement group | Design decision | Required evidence |
| --- | --- | --- |
| Public, local, no paid dependency, clean packaging | A07–08 | R01, R02, O01 |
| No controller, sensitive content, generalized host access or broad observation | A01–02 | S01–04, B01–03, W01, U01, I01 |
| Autonomous, scoped enrollment and retirement including shared stations | A01, A04 | K01–03, W02, B02 |
| Presence, execution evidence, visits, attempts, file metadata, permissions, quality | A02–03 | B01–03, W01–03, U01, I01 |
| Administrative label without behavioral link, roles, suppression, transparency | A04, A06 | D01–03, G01 |
| Offline behavior, confirmation, replay, failover, backup | A03, A05, A08 | T01–04, O01–02, P01–03 |
| Large fleets, cache trade-offs, modest local resources | A03, A05, A07–08 | P01–03, W03 |
| Product coverage and clear limitations on unsupported sources | A02, A07 | I01, U01, D03, G01, G02 |
| Retention, incident containment and phase approvals | A01, A04, A06 | G01–02, O02, K03 |

### Security · independent security reviewer

| ID | Exercise | Required result |
| --- | --- | --- |
| S01 | Isolated synthetic responder offers redirects, malformed status headers, bodies, destinations, scripts, config and prompts for more data | No new network destination, file read, child process, rule change, UI disruption, body parsing or unauthorized ACK. Document automatic browser and OS behavior. |
| S02 | Untrusted public edge, forged 204, wrong receipt key, stale digest, credential and trust rollover | No deletion until exact receipt. Public role cannot read fleet, sign receipts, change policy, access SQL or mint grants. Record residual impact of trusted verifier compromise. |
| S03 | Use different harmless sentinel strings in synthetic prompt, response, path, filename, file bytes, profile, URL query and clipboard fixture. Inspect authorized test boundaries, local outboxes, transient serializers, DB, logs, metrics, errors and backups | No sentinel or derived content reaches any collection path. Verify forbidden APIs were not called, not merely that the network lacked obvious plaintext. No sensitive payload in diagnostic failure cases. |
| S04 | Out-of-domain values, excessive counter/row/body sizes, unknown metric, wrong scope, altered signatures, future dates, replay and sustained valid-rate abuse | Reject invalid frames before mutation. Enforce queue, cardinality and CPU budgets. Demonstrate residual covert-signal limitations of legitimate fields. No false assertion that malicious hosts are trustworthy. |

### Key custody · deployment owner

| ID | Exercise | Required result |
| --- | --- | --- |
| K01 | Missing, empty or conflicting managed policy, expired voucher, wrong recipient, two keys for one ticket, grant loss, reset kiosk | Inactive by default. Exactly one approved binding. Recovery only for that same binding. No cloud sign-in, user identifier, baked-in secret or silent fallback. |
| K02 | Install Windows and two independent browser profiles. Label once, rename administratively, test duplicate asset names, swapped keys and malformed labels | Three keys, authorized admin-only inventory, no assumed person or machine count. No behavior payload carries a hostname. No rename by reporter. |
| K03 | Concurrent revocation, queued offline frames, local withdrawal during a callback, upgrade, repair, reassignment, complete removal | No write after authoritative revocation commit. Offline collection requires independent local withdrawal or grant expiry. No post-withdrawal capture, later send or enrollment fallback. Remove labeled state, owned secrets, queues, policy and keys on retirement. |

### Delivery · platform engineering

| ID | Exercise | Required result |
| --- | --- | --- |
| T01 | Power loss at mutable commit, seal, signature, request, ACK, local deletion and policy generation switch | One outstanding sequence, immutable retry, no confirmed double increment. Pre-commit and unknown outcomes explicitly accounted for. |
| T02 | Race two admissions for one key, same sequence with changed bytes, delayed lower sequence and identical retry after lost response | Exactly one effect for a committed batch. Changed bytes rejected. Retry receipt for current valid identical sequence only. |
| T03 | Kill verifier before and after commit, interrupt storage flush and receipt generation, race midnight closure | Either no durable change or exactly one accepted effect. No early ACK. Late arrivals cannot mutate published cells. |
| T04 | Correct and skewed clocks, D+8 and D+9 boundary, policy expiry, exhausted quota, storage read-only and browser profile eviction | No silent overwrite. Finite local reason and loss or uncertainty where observable. Fail closed for monitoring. Normal work continues. |

### Browser and native evidence · endpoint engineering

| ID | Exercise | Required result |
| --- | --- | --- |
| B01 | Baseline with no extension. Optional build on each exact approved origin, plus unapproved origin, iframe, guest, private and separate work profiles. Malformed synthetic messages and DOM drift | No page access in baseline. No out-of-scope events. Unknown when unclear. Test final packaged Chrome and Edge independently. Brave and Firefox remain disabled until equivalent passes. |
| B02 | Real TLS to a test server, browser sleep, worker restart, crash, policy refresh, storage loss and extension upgrade | Verified identity persistence, exact retry when durable, no fallback on missing policy, no transmission after disable. No Node replay substituted for browser TLS. |
| B03 | Synthetic file fixtures with picker, drop, removal, cancel, navigation, same file reselected, disabled button and repeated send. Query permissions in all supported states | One attempt at most per valid selection item, none after invalidation. All outcomes unknown. No inference of granted usage or successful transfer. Distinguish unsupported, unknown and observed. |
| W01 | Real approved Windows products and empty controls under the final service identity. Test different sessions, package family/runtime collisions, verified aliases, duplicate processes and synthetic name-only copies | Per capability show observed result, availability, confusion matrix, sample timing and reason. No positive from a name alone. No elevation to improve recall. No activation claim from installed CLI or IDE. |
| W02 | Twenty normal stop/start operations, stop during TLS timeout and active observation, boot, offline boot, upgrade, repair, uninstall and GPO withdrawal | All transitions valid with no contradictory stop error or orphan, stop within 10 seconds under selected test budget. Preserve key and queue for repair only. No local admin dependency at runtime. |
| W03 | Same signed synthetic workload on C# and Rust candidates for 24 hours | Record startup, CPU, peak RSS, private bytes, I/O, handles and faults. Aspirations <0.1% of one logical CPU idle and <30 MiB private working set. Prefer measured safety, accuracy and maintainability over a minor size difference. |
| U01 | Linux systemd, signed packaging and key storage, then separate macOS validation if supported | Lifecycle and least privilege equivalent to Windows. No unsupported capability marked healthy. Missing secure store disables enrollment. |

### Privacy and product · privacy reviewer and UX lead

| ID | Exercise | Required result |
| --- | --- | --- |
| D01 | Run 1, 4 and 5 keys, repeat one key, cross module, service, date and file buckets, test multiple profiles on one machine | Exact cells below five withheld in all roles, API, cache, exports and totals. No threshold override. Show eligible counts as lower bounds, never people. |
| D02 | Compare overlapping periods, dashboard roles, old sessions, expired rows, backups, rejected requests and different configurations | No key-to-activity drilldown, unsuppressed fallback, stale disclosure, hidden-cell subtraction or second release of a closed day. Independently assess inference with auxiliary knowledge. |
| D03 | Keyboard/screen reader use, mobile layout, deployment catalog, operator role, read-only viewer, permissions and risk explanations | Local assets only. Distinguish disabled, withheld, stale, unavailable and zero. Show observation vs inference. No device action controls. Explain closed day window and missing sources. |
| I01 | Optional infrastructure, OAuth and provider projection fixtures with unrelated domain, account, path, secret and authorized positive count | All disabled initially. Only pre-approved aggregate source output after separate review. No raw activity ingestion, broad admin grant or host mapping. No network hit counted as a user interaction. |

### Scale, releases and operations · SRE and release engineering

| ID | Exercise | Required result |
| --- | --- | --- |
| P01 | Dedicated 2 vCPU/2 GiB VM, real PG, 500 keys, TLS and signatures, concurrent dashboard reads. Warm-up, three measured runs and 24-hour soak | Proposed p95 durable normal ACK <200 ms, clear 12-hour 100/day reference backlog within 900 seconds of healthy recovery. Record client/VM CPU, RSS, disk latency, WAL, lock waits and p50/95/99. No duplicate increments or silent loss. |
| P02 | 500, 5k, 10k, 50k, 100k keys × 100 and 1,000 observations/day × 1, 12, 24, 72, 168 hours offline. Correlated NAT, one hot service, sparse spread, all reconnect, jitter, warm and cold TLS, duplicate and lost ACKs | Report offered and accepted rows, requests, cell increments and queue age separately. Show resources and the measured fleet limit. No scaling guarantee from arithmetic. Preserve healthy traffic, bounded memory and fair draining. |
| P03 | Compare direct PostgreSQL against one optional accelerator on the same workload. Include saturation, cache loss, quota, broker failover if selected, CPU stalls and database outage | Require a repeatable improvement in the failing bottleneck and no privacy or integrity regression. Cache unavailability never authorizes or confirms a write. No mandatory broker without evidence. |
| R01 | Two independent clean builds, signer provenance, incorrect digest, unsigned MSI, changed permissions, rotated keys, stale signed rollback, derivation and catalog comparison | Pinned trust outside release. Bind results to exact manifest and final deployed artifacts. Deny unsigned organizational installs, expired policy, altered binaries and unapproved downgrades. Resolve 0.2.4 evidence discrepancy first. |
| R02 | Clean Debian 13 without Docker and clean Windows without Git, SDK or Node, disconnected setup, interrupted migration, partial database, upgrade and rollback | Signed dependencies and prebuilt artifacts, idempotent resume, verified ownership and schema. No manual chmod or blanket execution-policy weakening. Never delete existing data to recover. |
| O01 | Disk nearly full, WAL/archive lag, degraded certificate renewal, failed backup, overloaded edge, application crash and dependency restart | Health distinguishes read, write, freshness, recovery point and restored viability. Safe metrics and actionable local codes only. No user workload interruption. |
| O02 | Restore to isolated scratch host, simulate lost primary, revoked keys, old replay cursor and deletion after backup, fence former writer | Match independent synthetic totals or explicitly quantify unrecoverable range. Reapply later revocations and retention before opening. Meet approved recovery objectives with evidence. |

### Governance · owner, independent security and privacy reviewers

| ID | Exercise | Required result |
| --- | --- | --- |
| G01 | Review purpose, lawful basis, applicable employee and classroom obligations, minimization, voluntary alternatives where appropriate, notices, review of need for a DPIA and deletion schedule | Record accountable approvers, supported populations and allowed capabilities. No real-user pilot until complete. Exclude minors and sensitive groups without explicit approval. |
| G02 | Tabletop compromised package, incorrect release, unauthorized observation, emergency withdrawal and independent audit | Demonstrate a stop from outside ingest, immediate server-side rejection, protected response record and signed remediation path. Unknown broad exposure or inability to stop is a release blocker. |

## Ordered work and exit criteria

1. **Design freeze.** Resolve archive identity, formalize the deployment profile, approve scope and retention. Keep old and new builds and evidence separate. Produce the exact signing and receipt test vectors before interface freeze.
2. **Minimal isolated slice.** Synthetic counter → persisted local queue → verified commit → receipt → thresholded view. No browser, real application sampling or broker. Require S, K, T, D, R and O cases relevant to the slice before extending it.
3. **Endpoint qualification.** Run W and B on final packages, one module at a time. Hold U and I behind independent gates. Exclude unsupported features explicitly. Simulated evidence is never a substitute for guest acceptance.
4. **Scale and incident qualification.** Run P, O and G. Compare optimizations by the same hardware, policy, output and durability assumptions. Record every failure and unselected test. Do not silently drop bad runs.
5. **Explicit decision.** Only after independent review consider a new approved pilot, starting with five synthetic test machines and then 25 under the same change process. No production authorization from this package.

Evidence record per case: case ID, UTC run interval, exact build ID, platform and signer, configuration digest, synthetic workload seed, expected/observed counts, p50/p95/p99 where meaningful, artifact location and retention, reviewer, exceptions, verdict PASS / FAIL / BLOCKED / NOT RUN. Never store real payloads or credentials. For accounting, compare unique committed totals to the independent synthetic oracle. Split unconfirmed items into committed-but-unacknowledged, never committed, deliberately purged and expired with unknown outcome. Do not count retries as new observations.

Current decision is GO for offline specification review and synthetic prototypes only. Organizational pilot and production remain NO-GO.


If the alternative receipt-date profile is selected, additionally run T02, T03 and D01–03 across a late delivery and a lost ACK spanning UTC midnight. Prove a single dated projection exists and its retention deadline follows PROTOCOL.md. The alternate profile is not covered by the offline model.
