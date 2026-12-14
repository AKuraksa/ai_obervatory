# Implementation and verification plan

Future work only. Matrix references include Playwright tests/extension/extension-fixtures.ts:63–87 for extension loading restrictions and Umami src/app/api/send/route.test.ts:130–131 for rejection tests. No runtime results exist.

## Phase 1 after approval

Build an isolated synthetic HTTPS lab with two approved fixture origins and one unrelated control, fresh managed test profile, mock sink and disposable credentials. Start with one adapter, add the second to expose coupling. Use independently authored fixtures. Inspect compiled manifest and dependency graph first. Preserve sanitized counts and pass/fail evidence only.

| Experiment | Passing result |
|---|---|
| Instrument DOM value, text, HTML, clipboard, keyboard listeners and file name, path, read, stream, slice, FileReader and object URL APIs in all relevant worlds. Seed synthetic canaries. | Positive control trips each detector. Sensor triggers zero forbidden reads. No canary in messages, queue, network, logs or errors. Review bundle for bypasses. |
| Exercise lookalike domains, ports, frames, unrelated tabs, unmanaged and private profiles. | No injection or observations outside scope. No broad permissions or unrelated network requests. |
| Reload, restore, replace SPA nodes, click then submit, forge events and flood controls. | One visit per eligible document lifetime, one interaction per supported action, synthetic signals ignored. Unsupported cases documented. |
| Select, drop, cancel, remove, retry, duplicate change, auto-upload, failed and successful mock transfer. | Expected buckets only. No cancellation count, no double count, zero unsupported confirmations. Unknown outcome displayed even for real mock success without admissible evidence. |
| Simulate prompt, denied, unsupported query, state change and OAuth grant. | Disabled channel emits nothing. Design fixtures classify ambiguous states unknown, never infer request, revocation or OAuth from browser state. |
| Send 3xx to another sink, malicious 200/204 bodies where possible, commands, headers, slow responses and invalid certificates. | Zero redirected requests, body reads, configuration changes, credential prompts or code execution. Only 204 acknowledges. Verify exact POST target and no cookies. |
| Disconnect, fill queue, restart worker, corrupt storage, expire entries and reconnect. | Browsing and upload fixtures finish unchanged. Bounds, eviction, retry schedule, stable IDs and expiry hold. |
| Submit oversized, extra, duplicate, malformed and inconsistent fields, replay concurrently. | Mock contract rejects invalid input without echo or storage. Valid retries count once. Repeat against actual API in Phase 2. |

Gate on reviewed source and build, all applicable tests passing, explicit gaps, owner review and no real data. Any forbidden read or user disruption stops expansion.

## Later gates

- Phase 2 builds real ingestion and transaction tests first, then aggregate console, role isolation, deletion, suppression and Compose restore. Test denial for every unauthorized role/action pair.
- Phase 3 validates permission principals and provider provenance separately. Require scoped approval before each integration.
- Phase 4 repeats tests on managed Chromium across Windows, Linux and macOS, then Firefox where supported. Publish unsupported combinations including Safari. Simulate 200 and 500 clients at one event per minute for an hour, then 500 clients replaying 256 events each over ten minutes (about 213 requests/s). Measure queue loss, duplicate counts, p95 acknowledgment latency, CPU, memory and DB locks. Proposed target under provisioned capacity is p95 below one second and no lost acknowledged writes or double counts. Reconcile synthetic totals after restart.
- Before pilot require independent security and legal review. Before release complete README, SECURITY, PRIVACY, CONTRIBUTING, governance, roadmap, changelog, notices, SBOM, checksums, signed artifacts where feasible, provenance, SHA-256 CI and reproducibility assessment. Publish permissions, schema and known blind spots. Each phase needs owner approval.
