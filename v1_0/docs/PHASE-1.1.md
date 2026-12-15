# Phase 1.1 · organizational enrollment and transport validation

**Synthetic lab only.** Phase 2 requires a new owner decision. The [specification](PROJECT-SPECIFICATION.md), [enrollment decision](adr/0006-organizational-enrollment.md) and [threat model](LAB-BOUNDARIES.md) define the current scope. An enrolled installation can operate across shared sessions. Individual profile approval is optional.

## Reproduce the lab

Use a disposable Windows environment isolated from external services. Use the reviewed versions in the [SBOM](../sbom.cdx.json). Node needs WebCrypto, SQLite and process-scoped CA support. The OpenSSL helper uses version 4 certificate validity arguments. Follow [README](../README.md) for executable and module paths. Keep Chromium sandboxing and certificate verification enabled. Leave loopback port 9443 free. Tests use synthetic pages and temporary profiles and keys. Rebuild the disposable environment after an interrupted run.

| Run from the repository root | Evidence and limitations |
|---|---|
| `node tests/inventory.cjs` | Direct tool versions, manifest version and static import boundaries. No binary provenance guarantee. |
| `node tests/security.cjs` | Manifest, sender, schema, redirect, body handling and Node mutual TLS regressions. |
| `node tests/validation.cjs` | Named Node tests of signed events, invalid certificates, replay, revocation, hostile replies, capacity, retries and optional sensor totals. VM tests use accelerated retry delays. |
| `node tests/profiles.cjs` | Fresh data directories with no sign-in. Simulated fleet policy, key persistence, independent installations, issuer mismatch, optional profile restriction and offline inventory checks. |
| `node tests/browser.cjs` | Four local page fixtures, temporary isolated-world traps, simulated managed policy, captured signed records and Node replay. |
| `node tests/browser-tls.cjs` | No traffic before authorization. An untrusted TLS listener must receive no HTTP requests after simulated approval. |
| `node tests/direct.cjs` | Separate mandatory gate. Locally provisioned, signed browser requests reach the fixed loopback destination through real worker fetch. Judge delivery only from accepted records and transport acknowledgments. |

Require each program to complete successfully and retain synthetic counters and failure categories only. A successful replay or valid Node certificate check cannot substitute for the direct run.

### Direct HTTPS matrix

The installer uses a local package pinned to the lab issuer. It verifies initial denial and provisions the installation without sign-in, a managed policy stub or a manual key approval. The test adds one ephemeral CA to the closed temporary profile's Chromium ServerCertificate database using the [Chromium trust metadata format](https://chromium.googlesource.com/chromium/src/%2B/refs/tags/135.0.7044.0/components/server_certificate_database/server_certificate_database.proto). This fixture is browser-version-specific. It never writes the host trust store. The browser restarts on the same enrollment for each case.

A visible synthetic document, four permission snapshots and one trusted send click produce six observations. The signed POSTs are measured separately from the browser diagnostic GET. Require authorization, a responsive page click and zero pending jobs at the end of every case. The same listeners also receive four independent Node GET controls trusting only the test CA. Expect HTTP 400 twice for the two valid launches, `ERR_TLS_CERT_ALTNAME_INVALID` for the wrong IP and `CERT_HAS_EXPIRED` for the expired leaf. Count the four controls separately from the six browser cases.

| Scenario | Required result |
|---|---|
| Valid server, first launch | Probe returns 400 for the unsupported GET. Six signed records accepted and six 204 acknowledgments. |
| Wrong certificate IP | Probe and all 18 attempted POSTs fail with `ERR_CERT_COMMON_NAME_INVALID`. No record accepted. |
| Expired certificate | Probe and all 18 attempts fail with `ERR_CERT_DATE_INVALID`. No record accepted. |
| Closed listener | All 18 attempts encounter connection refusal. No record accepted. |
| Silent TCP listener | All 18 attempts fail after the bounded timeout sequence. No record accepted. |
| Valid server after restart | Six signed records accepted and six 204 acknowledgments again. No manual enrollment. |

A substitute certificate or a generic CA error leaves the valid, hostname and expiry cases unresolved. Record the observed failure and rerun in a separate isolated lab with a known certificate path. Do not trust a substitute issuer, change host security controls or replace network functions.

## Organizational acceptance criteria

1. **Independent enrollment.** One organization policy covers at least two fresh installations with distinct non-exportable signing keys. No human profile approvals, cloud account, device fingerprint or secret shared among installations. Repeat provisioning without changing the existing key. Preserve the key over restart. Reject stale proof of possession. Deny missing or forged grants, wrong issuer, mixed scopes and ambiguous policy.
2. **Distribution.** In separate controlled Chrome and Edge labs, target one group with a genuine GPO or MDM deployment. Verify extension installation, effective policy source and removal on targeted and excluded machines. Exercise the local installer path separately. Only the lab harness may use Playwright worker access. A deployment needs a reviewed one-time provisioning mechanism with no ongoing automation, privileged resident agent or inbound command channel.
3. **Shared use.** Exercise anonymous regular browser sessions, local accounts, domain sessions, multiple users on a classroom station and kiosk resets. No interactive account selection or individual identity fields. Shared sessions on one persistent installation can contribute to one counter. Two enrolled profiles on one station may have two sensor keys. A fresh reset must stay silent until fresh enrollment. Never infer unique people or hardware counts.
4. **Optional restrictions.** In fleet mode all properly enrolled installations in scope may operate. In profile mode require the selected key and scoped grant. Verify a second disallowed profile, disabled policy, live withdrawal, uninstall and reinstallation. Verify private and guest modes remain outside coverage. A regular session without a person identifier is separate from the browser's guest mode.
5. **Issuer and receiver separation.** Verify proof of key possession and the issuer grant. Pin the issuer public key and digest of the current member list in a separate deployment trust record. Reject altered, stale or foreign inventories and unknown or revoked signing keys. Check revocation at both ends. No registration through ingestion.
6. **Data minimization.** Preserve all previous negative tests. Require aggregate counters by default, accurate opt-in per-sensor counts, unchanged event fields, and no account, session or person identifier. Verify protected content stays out of payloads, headers, storage, diagnostics and error logs. Unknown upload outcomes are acceptable. Never expand collection to improve transfer precision.
7. **Transport and integrity.** Pass the direct matrix and independent untrusted-certificate check. Preserve strict validation, deduplication, bounded retry and queue behavior, hostile response handling and uninterrupted browsing. Record restart losses and remaining replay risks.

Real deployment and session cases require independent lab evidence. The policy simulation and local Playwright installer establish only prototype feasibility. No production authorization follows from a passing suite.

## Build and CI

No transpiler or package installation is needed for the sensor. The [workflow](../.github/workflows/lab.yml) defines regression commands and a test archive with a SHA-256 checksum. Use an ephemeral isolated runner with reviewed tools, restricted egress, no production secrets and trusted main-branch code only. Never assign public fork jobs to that runner. ZIP timestamps are not normalized. GitHub SHA-256 checkout, runner compatibility and action execution remain unverified. The workflow does not approve the direct gate or deploy software.

See the [current decision](../research/reports/PHASE-1.1-SUMMARY.md) and [transport results](../research/reports/TRANSPORT-VALIDATION.md). A failed mandatory gate blocks MVP.
