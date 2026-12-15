# Phase 2.3.1 | 0.2.4 laboratory candidate

## 1. Executive summary

Administrators can find a machine by short hostname in Sensors, inspect name collisions and manage older entries. Analytics remain aggregate. This is a candidate for independent guest testing only.

## 2. Baseline audit

The original inventory displayed opaque key prefixes. Review covered the native senders, Nginx header allowlist, receipt transaction, migration, management API, Next.js session and actions, extension transforms, test fixtures and release allowlists. Historical guest evidence is scoped to its original version. See REQUIREMENTS-TRACEABILITY.md for the module audit. This engineering review cannot certify all source paths.

## 3. Requirements traceability

REQUIREMENTS-TRACEABILITY.md maps baseline, change, confidence and gate. PHASE-2.4-ACCEPTANCE.md retains the manual gates, including guest-only operations.

## 4. Implemented functionality

Windows and Unix send optional signed inventory headers. The additive migration stores only the latest accepted short name. The administrator sees a sorted list, partial local search, duplicate warning, missing-name filter, module and authorization filters, and a manual fallback. The console uses aggregate dimensions after suppression. Other changes cover durable browser retries, cleared file selections, navigation reset, publisher reference rotation, infrastructure packages, local inference counter projection, deployment helpers, health checks and a test runner.

## 5. Resolved findings

A key prefix alone was difficult to reconcile with inventory. Native names are authenticated separately from observations. A duplicate receipt cannot roll back a rename. Manual assignment cannot overwrite native evidence. Withdrawing authorization removes the label on server revocation. Queue attempts preserve the original event ID. A changed DOM cannot authorize a broader collection mechanism.

## 6. Remaining findings

See KNOWN-LIMITATIONS.md. Operational release readiness, browser transport, sustained load and end-to-end rollout remain open. No live IDE activation, CLI execution, confirmed transfer or confirmed interaction claim.

## 7. Upstream decisions

UPSTREAM-RESEARCH.md records the interface and licensing review. Existing packaging and test infrastructure retained. No new vendor SDK.

## 8. Security review

An issuer compromise permits fraudulent grants. Isolate the authority and revoke compromised identities. A malicious receiver can discard or expose data but cannot issue sensor instructions. Treat infrastructure positives and endpoint labels as claims. Local privileged configuration, publisher pins and authenticated ticket delivery are separate trust boundaries. Forged package metadata, extensions or pages can mislead evidence. Reject unknown fields and signatures, invalid grants, redirected delivery, repeated IDs and invalid labels. Keep queues bounded. Test link handling, denial of service and package substitution again on guests. Never install from an unverified archive.

## 9. Privacy review

No names in behavioral rows or viewer inventory. Use only non-personal device names and avoid header logging. The five-identity threshold applies before interactive filtering. Overlapping periods and external knowledge may permit inference. Avoid sparse exports and per-device activity views. See PRIVACY-THREAT-MODEL.md.

## 10. Capability matrix

See MONITORING-CAPABILITIES.md and OBSERVATION-SEMANTICS.md. Infrastructure and operating system readiness are separate from synthetic parser coverage.

## 11. Actual test evidence

Local Windows workstation, synthetic fixtures only. Platform build, endpoint self-test, platform regression tests, legacy validation, Chromium console and privacy fixtures, synthetic SQLite, shell syntax and packaging checks. The browser console exercised LAB-PC-017 lookup, no match and manual assignment. Fleet tests cover signed inventory, tampering, duplicate names, replay, rename, viewer exclusion and revocation. Running the receiver and dashboard in a test harness does not exercise a deployed Nginx or installed service.

MV3 recovery passed in a separate synthetic test with a longer startup wait and explicit worker initialization. Chromium enrollment and signing yielded ten accepted events through Node replay. Two pending UUIDs survived a profile restart and were offered again. The selected consolidated run passed W02, I02, F01, B02, D01, I01 and R01. Nine unselected cases are marked NOT TESTED in that run. Initial synthetic Chromium runs missed registration or did not observe retransmission after restart. A pending worker initialization may exceed the original fixture timeout. This check captures extension fetch and uses Node TLS replay. It cannot certify browser TLS.

## 12. Performance

Windows, verified loopback TLS and PGlite. 500 keys, 1,483 unique accepted, 50 repeated, zero rejected, 95,168 ms, 15.58 unique/s. Request p50/p95/p99 511/3,345/4,994 ms. Combined process CPU 11.063 user and 7.953 system seconds, final RSS 92,979,200 bytes. Three measured relations grew by 778,240 bytes. The earlier acceptance fixture passed. One subsequent standalone attempt failed without a diagnostic category. A repeat with categorized errors produced the figures above. The substantial slowdown and intermittent failure remain open. Rerun on a quiet dedicated guest before sizing.

The earlier PGlite comparison was 10,172 ms, 145.79 accepted/s and 75/282/462 ms p50/p95/p99. Local contention varies. These measurements do not establish PostgreSQL sizing. The replay workload delays 50 queued bodies on disk and repeats each request. It does not reboot endpoints. With 200–500 installations and one page per day, expect 200–500 visits and up to 1,200–3,000 permission states, plus each observed click and file action. A single positive per five-minute interval would add up to 288 records per day per source and service. At a 30-minute polling interval, budget 48 probes per day per device before aggregation. Keep ten-second polling confined to lab machines. Uniform-phase simulation predicts 20/50/100/100 percent visibility for 2/5/15/30-second lifetimes at ten seconds, versus 0.11/0.28/0.83/1.67 percent at 30 minutes. Actual CPU, memory, disk, wire traffic and duration on installed endpoints remain unmeasured.

## 13. Deployment

Verify the outer digest and independently pinned detached signature per platform/DEPLOYMENT.md. Use fresh guests. See FLEET-DEPLOYMENT.md and INFRASTRUCTURE-INTEGRATIONS.md. Upgrade the receiver, proxy and console together before upgrading clients. Existing grants are retained by design. Verify migration from each earlier version on separate guests.

## 14. Acceptance

Follow PHASE-2.4-ACCEPTANCE.md. Use the runner in platform/ops/accept.cjs and retain each JSON and Markdown pair. Never infer acceptance from the exit status of a partial selection.

## 15. External prerequisites

Isolated Debian and Windows guests, approved TLS trust, approved signed software, protected unique delivery, independent signer pin, real disposable PostgreSQL and reviewed source-side projections. See OPERATIONS.md for diagnostics and retirement.

## 16. Decision

Conditional GO for isolated Phase 2.4 acceptance. NO-GO for an organizational pilot or production. Stop on unauthorized observation, failed verification or duplicate counting.
