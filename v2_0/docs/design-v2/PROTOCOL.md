# Proposed telemetry contract 4 / registry 1

This is a breaking design sketch, subject to independent review and cross-language test vectors. Version 4 distinguishes the proposal from earlier JSON versions 1 to 3. Units are immutable, pre-aggregated counter deltas. There is no event journal or general message field. The model covers only the body and selected state transitions. Authentication, storage, policy and the receipt protocol are design requirements.

## 1. Body

Only compact ASCII JSON arrays of unsigned base-10 integers. No objects, nulls, strings, booleans, exponents, signs, whitespace, comments, alternate encodings, compression or trailing bytes. Parse with limits before allocation, then re-encode and require identical bytes. Maximum body 16,384 bytes, depth three, at most 16 decimal digits per integer, 1–100 rows. No empty behavior heartbeat. Reject the entire frame on one bad field or any unknown version. Nothing in a rejected body is logged or echoed.

```text
[4,1,utc_day,sequence,[[service,metric,detail,size,state,increment],...]]
[4,1,20000,1,[[1,1,0,0,0,2],[1,2,0,0,0,1],[1,4,2,1,0,1]]]
```

The synthetic example states two visible document visits, one send click and one document selection. It provides no evidence of a successful upload. Day is an integer UTC date since 1970-01-01. Use a single day per frame, from today's UTC date back to eight dates earlier inclusive. No future day. Sequence is in [1, 9007199254740991] per key generation. Increment is in [1, 1000]. Sort rows strictly by the first five numbers. Do not repeat a cell. Grant scope is authenticated separately, never provided as a free choice in a row.

| ID | Vocabulary |
| --- | --- |
| Browser services 1–6 | 1 ChatGPT, 2 Claude, 3 Gemini, 4 Microsoft Copilot, 5 Perplexity, 6 DeepSeek |
| Desktop services 11–18 | 11 Cursor, 12 Windsurf, 13 Ollama, 14 LM Studio, 15 GPT4All, 16 ChatGPT desktop, 17 Claude desktop, 18 Codex desktop. A package family shared by programs needs independent product evidence. |
| CLI services 21–23 | 21 Codex CLI, 22 Gemini CLI, 23 Claude Code |
| IDE services 31–34 | 31 GitHub Copilot, 32 Cline, 33 Continue, 34 Roo Code |
| Permission details 1–6 | Microphone, camera, geolocation, notifications, clipboard-read state, clipboard-write state. No clipboard access. |
| Permission states 1–5 | Prompt, granted, denied, unsupported, unknown |
| File details 1–12 | Image, document, PDF, spreadsheet, presentation, structured, archive, source, audio, video, other, unknown. |
| Size 1–6 | Below 100 KiB, from 100 KiB to below 1 MiB, from 1 to below 10 MiB, from 10 to below 100 MiB, 100 MiB and above, unknown. Zero bytes belongs to bucket 1. |

| Authenticated scope | Service | Metric | Required dimensions | Meaning in reports |
| --- | --- | --- | --- | --- |
| Browser | 1–6 | 1 | detail, size and state zero | Visible top-level document, observed once |
| Browser | 1–6 | 2 | all zero | Trusted send control interaction, inferred intent |
| Browser | 1–6 | 3 | Permission detail, size zero, permission state | Browser query, unavailable or unknown. No consent or access claim |
| Browser | 1–6 | 4 / 5 / 6 / 7 | File detail, size, state zero | Selected / dropped / observed removal / inferred attempt. Outcome always unknown |
| Native | 11–18 | 10 / 11 | all zero | Verified installation receipt / inferred running observation |
| Native | 21–23 | 12 | all zero | CLI package evidence only |
| Native | 31–34 | 13 | all zero | IDE extension evidence only |

All remaining combinations are forbidden. These finite labels represent the maximum grammar, not authorization to enable every adapter. Apply a smaller, signed, locally approved subset and the corresponding server grant subset. Inactive service IDs never enter the collector. No inferred transfer success, person, supplemental text, precision timestamp, hostname, filenames, file digests, byte samples or extensions to this frame. Permission request or revocation and approved provider or network counters require separate evidence and a separately versioned review. Do not repurpose metric IDs. The server derives display labels, confidence and source from the registry.

## 2. Delivery and positive confirmation

* One static locally provisioned HTTPS destination per purpose. Only POST to a fixed versioned path. No URL parameters, userinfo, arbitrary headers, redirects, cookies, client-supplied return URLs, client-controlled proxy, alternate service discovery, policy fetch, response-body processing or server-driven delay. Exclude ambient browser credentials and referrers. A browser can generate unavoidable request metadata. Strip it from upstream application logs. Deny unsupported methods, oversized headers, content encodings and ambiguous framing at every boundary.
* Use maintained OS and browser TLS implementations, hostname checks, approved trust and a tested certificate rotation and revocation path. No silent plaintext or validation bypass. Resolve failure by approved trust repair. Endpoint behavior is bounded by local configuration. Validate egress restrictions beyond application code.
* Candidate detached JWS using ES256 with an exact protected header, fixed algorithm and strict key ID (a derived fixed-width fingerprint). Resolve keys only from the commissioned local trust map. No unprotected header, algorithm choice, external key URL, arbitrary certificate chain or compression. Authenticate protocol, audience, organization domain, scope, registry, key generation, path and canonical payload. Freeze the complete envelope atomically. Use a standard library and published RFC 7515/7518 test vectors. Require interoperation and negative review of the exact signed encoding before shipping. Deduplicate by canonical payload digest within the bound installation and scope. No arbitrary sign API.
* Proposed final ACK is HTTP 204 with no body and one bounded receipt header carrying the fixed-length ES256 signature for the committed request binding. A separate verifier with a purpose-limited receipt key signs a fixed committed domain, audience, generation, fingerprint, sequence and body digest only after a positive commit or an identical committed retry. Pin the receipt verification key through independent provisioning. Never fetch keys from the response. Reject duplicate or malformed receipt headers. No variable action, reason or scheduling field. No client-side processing of any response entity, including errors.
* Delete only the matching outstanding frame after verifying TLS, status and receipt for that exact frame. A forged or stale 204 from the edge cannot acknowledge another batch. This extra signature consumes CPU and requires rotation testing. Compromise of the verifier/receipt key can still cause loss. A software signature is not proof that storage hardware survived a disaster. Benchmark both verification and receipt creation.
* Timeout, refused connection, overloaded 429/503 and uncertain outcome retain the frame. Use locally timed exponential jitter, bounded retry rate and an overall budget. For other responses retain and quarantine the frame, alert locally with finite codes and retry under conservative local rules only. No status grants new rights, disables a client permanently, triggers destructive cleanup or switches trust. Never follow redirects. A failed authorization check is handled through the separate trusted policy channel. A revoked key is rejected at commit even if a cached admission check succeeded.

## 3. Collector state machine and bounds

```text
inactive → commissioned → authorized → accumulate counts
   ↑             ↓             ↓               ↓
policy invalid or withdrawn     └── single immutable frame → in flight
                                               ↑               ↓
                                  local retry after timeout   verified ACK → release frame
```

Separate storage per generation. Native SQLite WAL with synchronous FULL for writes that are designated durable, atomic transactions, restrictive ACLs, OS-protected key material, authenticated encryption where required and tested recovery from power loss. Include journal, temporary and WAL files in the audit. Browser IndexedDB commits, worker restart recovery and quota accounting are necessary. Request supported durability and treat browser eviction, profile reset and removal as possible loss. Never claim equal durability across platforms. Persist counts only. Avoid writing every DOM notification. Coalesce only before an observation is counted as durable and explicitly account for that pre-commit loss window.

1. Gate each signal at collection, accumulation, freezing and transmission. Use a local policy generation to invalidate races, including asynchronous browser permission callbacks. Stop and discard unauthorized work. Bind counters to one UTC day and approved service cell. At most 1,000 per active counter between seals. Record finite loss or clipping counts locally. No raw fallback queue.
2. Select the oldest day first, up to 100 cells. In one durable transaction reserve the next sequence, copy its exact canonical bytes into the frozen slot and remove exactly those increments from the active map. If external signing is asynchronous, use an explicit sealed-but-unsigned stage and persist the envelope before any send. After a crash resume the same stage. New increments go to a different mutable map. Never edit a sent frame. Enforce one uploader and one unconfirmed sequence with a transactional lease, including after worker restarts.
3. Budget initially at most nine UTC dates, 20,000 distinct active cells, 4 MiB logical serialized queue and one frozen frame per installation. The finite browser vocabulary permits 1,920 cells per day at full scope (6 × (2 + 6 × 5 + 4 × 12 × 6)). Nine dates permit 17,280. Confirm physical storage including WAL and browser overhead separately. Bound by the first limit reached. Protect the outstanding frame, refuse new excess increments, persist a coarse overflow counter and show a local warning. Never grow into a disk outage or silently overwrite the oldest entry.
4. Keep day D through D+8 inclusive, expiring at 00:00 UTC on D+9. A seven-day outage leaves at least one full day for normal scheduling and catch-up under correct clocks. This is a declared testing envelope, conditional on valid grant, policy, trust, available disk, no clock discontinuity and capacity. Expired unsent items leave a local loss count. A sent frame lacking an ACK has an unknown outcome, tracked separately in production. Never regenerate it with a new ID. Allowed sequence gaps cover expiry. Expire based on a validated UTC clock, use a monotonic timer for waits. On implausible clock changes quarantine until corrected or securely retire under local retention policy.
5. For normal installations choose four evenly spaced, independently offset reporting opportunities per day. Empty behavior frames are prohibited. If required, use a separate fixed-cadence operational heartbeat with no behavioral dimensions. Polling cadence, browser events and transport are independent. Optional 30-minute fast reporting after a qualified interaction is off by default, including lab. An independent approved policy may enable it with a 24-hour local cooldown, clear evidence definitions and a metadata privacy review. It can reveal timing even without text. Process presence and page visits alone must not trigger it. Test-only 10-second sampling never ships as a fleet default.
6. On uncertain delivery, persist the next allowed retry using bounded full jitter and a local minimum gap. For a known recovery after an extended outage draw an independent delay in [0,600) seconds. Without a trusted recovery signal, use the ongoing randomized retry schedule capped at 600 seconds. Do not sleep through the retry then add a second full window. Do not reset timers on process restart. Pace catch-up at most one frame per second per key initially, with capped concurrency, no repeated enrollment and no dependence on user work.

## 4. Atomic apply

Dedicated organization database or physically isolated schema ownership. Revoke PUBLIC permissions. Keep membership and high-water data in the same transactional domain. Separate read-only projections for operations and publication. Only migration owners can change schema. Verifier has a narrow execution privilege. For privileged stored procedures bind a safe search path, fully qualify objects, reject dynamic SQL, revoke public execution and use a non-login owner with the minimum rights. Re-check the finite domain and constraints inside the trusted boundary.

| Logical data | Primary invariant | Retention direction |
| --- | --- | --- |
| membership | one row per public key generation, scope, valid interval, revoked flag and authenticated issuer reference | until expiry plus bounded anti-replay grace. Permanent generation reuse prohibited |
| cursor | generation → highest sequence and last bound digest. No stored payload or linked action list | keep while grant can be accepted. Purge digest once no retry is valid, retain denial state |
| daily_cell | (day, scope, service, metric, detail, size, state) → checked bigint total and threshold flag | public projection only after closure. Drop staging at closure |
| threshold_witness | cell + domain-separated pseudorandom token, no identity column | no more than four distinct temporary tokens per cell, purge at eligibility or closure |
| release | immutable eligible daily cells for one organization with fixed window | delete at D+30 under proposed policy |
| inventory | installation fingerprint, approved label, module, coarse independent health and administrative state | purge label at authorized revocation or decommission. Separate database |
| operations | administrative action code, authorized administrator reference, day, outcome and bounded target reference if needed | restricted retention approved separately. Never record activity or request bodies |

```text
Before transaction: enforce resource limits, verify grant and request, decode and validate.
BEGIN
  lock publication boundary for day in shared mode, verify still open with trusted clock
  lock current membership and cursor for the key generation
  re-check scope, authorization, validity and revocation
  lower sequence                         → reject with no changes
  equal sequence and different digest    → reject and increment aggregate conflict metric
  equal sequence and same digest         → no business change, retry may be acknowledged
  higher sequence                        → apply valid increments once in canonical order
      lock aggregate rows consistently, update distinct threshold witnesses and checked totals
      update cursor and digest in the same transaction
COMMIT under declared durability policy
only then sign the exact receipt
```

Maintain a consistent lock order for revocation, day closure, key cursor and sorted cells. Staging never persists plaintext key-to-cell pairs, raw inbound batches or signatures in an auxiliary queue. While processing, the trusted verifier sees the pair. A compromised process or privileged database observer can still correlate transactions. Test deadlocks, duplicate in-flight commits, signature cost, WAL saturation and key revocation races with real PostgreSQL. With a matching unexpired retry, an ambiguous commit is resolved by replay. A stale local backup or clone must not reset the key's sequence. Quarantine conflicts and commission fresh keys under independent authorization when necessary.

## 5. Privacy release

A cell becomes eligible only after contributions from at least five distinct authorized installation keys at commit time. Derive a domain-separated token with a protected day key and unambiguous length-framed organization, cell and generation inputs. Compare tokens only within that cell. On reaching five erase the tokens and keep the eligibility bit. Remove all witnesses and day secrets at closure. Resist offline key enumeration by separating the witness secret from stored tokens. This is pseudonymization, not anonymity. Five keys can belong to one person or one machine. Do not lower this limit for administrators, test profiles or exports. Do not sum suppressed cells into totals. Threat-model collusion and multiple profiles before deploying. Exclude small groups altogether if needed.

Close D exactly once on or after UTC D+9, with an exclusive day barrier and idempotent publication. No late edits, provisional behavioral deltas, per-key drilldowns or totals that reveal withheld values by subtraction. Use one fixed projection and a common retention policy for the UI, API, caches and permitted exports. All aggregate counts are labeled visible lower bounds. With a D+30 deletion deadline the steady state gives 21 closed days. Offer 7 complete days and a clearly marked incomplete 30-day calendar view. A full 30 closed days needs explicit D+39 retention approval or a separately reviewed different design. Only technical health can be near-real-time. A separate synthetic test store can advance the virtual date and inject test keys without weakening a live threshold.

Ensure snapshots, queues, backups, audit trails, crash handling and recovery do not resurrect expired or revoked material. Do not call this differential privacy. Additional independent review is required for granular file cells, overlapping windows, rare categories or any external publication.


### Optional faster product decision, outside the reference model

If timely trend reporting is more important than exact observation dates, choose **one alternative axis per deployment**. Aggregate and publish once by trusted UTC day of first durable acceptance, closed at the next UTC boundary, with the same five-key rule. Keep the signed observation date only for the age check. Persist the acceptance-day bucket, never both views. The trusted database transaction chooses the open acceptance day under the publication barrier. A retry resolves against the existing replay cursor and cannot add to a new day. Enforce D+30 deletion relative to the oldest possible contributing observation by deleting an acceptance-day snapshot no later than its day +22. A longer history needs separate retention approval. An outage produces apparent activity at recovery. Label this view “received counts” everywhere, with no usage-date claim. This design trades temporal accuracy for next-day availability. Never expose a toggle showing two overlapping releases of the same observations. Reset the measurement period at a controlled cutover. Use the delayed observation-day profile by default. Assess differential disclosure of visible aggregate series independently.
