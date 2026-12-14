# Phase 2 · Implementation record

Scope is a working signed path with optional evidence sources. Synthetic development only. No pilot authorization.

1. Audit. Six ADRs, the specification, v1 schema, [reuse review](../research/reports/COMPONENT-REUSE-MATRIX.md), [security analysis](../research/reports/SECURITY-ANALYSIS.md), [prior evidence matrix](../research/reports/PHASE-1.2.md), lab receiver, signing worker, ownership guard and regression harness were the starting points. Several are untracked in this checkout. The receiver uses volatile maps, a lifetime request cap and no administration boundary. The separate issuer and browser validation can be reused. Keep the fixture snapshot reproducible.
2. Preserve [operator results](../research/reports/VMWARE-RESULTS.md). No root cause inference from another environment.
3. Research and [scope decision](adr/0007-modules.md). Reject excessive visibility.
4. Implement a versioned projection, optional Windows observations, a browser package and separate enrollment.
5. Persist signed observations transactionally and deliver aggregate console views.
6. Verify real local TLS, restart and dashboard rendering. Prepare distribution and explicitly list unverified guest and deployment gates.

## Verification record · 2026-12-14

| Path | Result and boundary |
|---|---|
| Browser v1 fixture in VMware | Operator evidence only. Two installations, real enterprise settings, private CA, synthetic page. No claim about the new receiver. |
| Build | NestJS TypeScript, Next.js webpack and .NET 8 Release passed locally. No external NuGet packages. The SDK Git integration was disabled because it rejects SHA-256 repositories. No Git conversion. |
| platform/test/path.test.cjs with ENDPOINT_TEST and CONSOLE_TEST | 3/3 tests passed. Real loopback HTTPS with temporary CA and signed CRL, PGlite disk restart and separate enrollment. Synthetic .NET input appeared in Applications. Viewer and administrator navigation exercised all ten pages and logout. Bad trust, missing authorization, forged evidence, replay, conflicting ID, concurrent requests, revocation after restart, key replacement, expiry, blocked-key retention and rate cap checked. |
| Capacity sample | 50 writes in 386 ms in the final local run with one key and ten concurrent requests. The 181st request for a key hit the limit. No extrapolation to fleet throughput. |
| Guest transport script | Passed against local listeners, one increment from two deliveries. Not run between the VMs. |
| demo.cjs --check | Passed, including a signed .NET synthetic observation and Next HTTP response on loopback. |
| test/mv3.cjs | Real Chromium extension and profile restart. Synthetic ChatGPT fixture. Enrollment, selection, inferred attempt, permit snapshots and eight accepted events. The test substitutes fetch with a queue and forwards signed bytes over independently validated Node TLS. No canary in observed requests or report. |
| test/browser.cjs | BLOCKED at browser TLS. Chromium reported ERR_CERT_AUTHORITY_INVALID despite a visible temporary CA. The security-state leaf comparison returned false. The underlying cause is unconfirmed. No trust bypass. |
| Existing lab, security, validation and coverage-research suites | Offline owner checks, DNS and IP SAN checks, security suite, 29 validation tests and two evidence tests passed. |
| Dependency checks | 262 npm lock entries reviewed by metadata, 218 installed locally without lifecycle hooks. npm audit --omit=dev reported zero known findings at check time. Not a source or image audit. |
| Packaging | PowerShell and Bash syntax checks, YAML parsing, local hashes and narrow secret/path checks passed. Unsigned artifacts. No claim of release integrity until independently signed. |
| Infrastructure | NOT TESTED Docker build, PostgreSQL service, Nginx routing, migration upgrade, backup restoration, issuer host separation, CI checkout and artifact upload. No Docker or standalone PostgreSQL available here. |
| Device operations | NOT TESTED actual Windows inventory, persistent CNG keys, deployment scripts, GPO force-install, remote ticket distribution, live withdrawal, shared sessions, kiosk recovery, cross-account isolation and Firefox or Brave. No live AI traffic. |

## Protocol and release decision

The [OpenAPI document](../platform/openapi.yaml) describes the transport. Browser v1 retains the prior body, adds public proof headers and cannot use the old receiver interchangeably. The v2 endpoint carries one closed presence or availability sample. No generic event dictionaries, file confirmations or correlation identifiers are accepted. Authentication requires a fixed-scope grant and a P-256 SHA-256 signature over exact compact JSON, both 64-byte IEEE P1363 signatures encoded as Base64. UTF-8 bytes must match JSON.stringify of the parsed object. Only today and yesterday in UTC are valid. One UUID is reused on retry. Revocation is independent of the issuing service and has no remotely delivered configuration effect.

Development GO. Pilot and production NO-GO. Resolve the high risks in [the threat review](../THREAT-MODEL.md), validate distribution and guest TLS, exercise privacy controls on disposable devices, perform 500-client capacity and backup restoration trials, complete accessibility and independent security review and obtain explicit authorization. [Setup and test commands](../platform/README.md).
