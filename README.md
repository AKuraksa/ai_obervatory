# AI Observatory

**Phase 2.1 development candidate.** See [deployment and verification](platform/DEPLOYMENT.md), [decision and test status](docs/PHASE-2.1.md) and [operating boundaries](docs/adr/0008-deployment.md). Do not deploy to real users.

An Apache-2.0 self-hosted platform for aggregate AI evidence. **Phase 2 development build. Synthetic data only. No pilot or production deployment.**

Start with the [local demonstration and deployment guide](platform/README.md). The [implementation record](docs/PHASE-2.md) distinguishes verified components from pending guest tests. See [architecture](ARCHITECTURE.md), [privacy notice](PRIVACY.md), [threat model](THREAT-MODEL.md), [security policy](SECURITY.md), [API](platform/openapi.yaml), [dependency inventory](platform/sbom.cdx.json) and [changes](CHANGELOG.md).

## Earlier browser laboratory

[VMware results](research/reports/VMWARE-RESULTS.md) cover the earlier two-guest test. [Phase 1.2](docs/PHASE-1.2.md) addresses desktop and IDE coverage. Never load this build into a real profile. The manifest names real origins. The browser harness fulfills synthetic navigations locally.

The [project specification](docs/PROJECT-SPECIFICATION.md) covers employee and student workstations, classrooms and kiosks. An organization can authorize a group without naming people or approving every profile. Each installation still needs its own automatically provisioned key and signed grant. The lab tests a local installer and simulated fleet policy. GPO and MDM deployment remain unverified. [ADR 0006](docs/adr/0006-organizational-enrollment.md) explains the separate provisioning authority and optional profile restriction.

The Chromium MV3 sensor counts visible documents and trusted send clicks in recognized forms. It records coarse file metadata and reports transfer outcome as unknown. A loopback HTTPS receiver keeps counters in memory. There is no dashboard, vendor service or persistent event store.

## Run from the repository root

Use an isolated Windows lab with reviewed Node 24.22.1, OpenSSL 4.x, Playwright Core and its matching Chrome for Testing already available. See [component inventory](docs/COMPONENTS.md) for tested versions. No package installation or browser download runs in these scripts. Set OPENSSL to the executable path if outside PATH and PW_MODULE to the absolute playwright-core package directory if outside normal module resolution.

```powershell
node tests/inventory.cjs
node tests/security.cjs
node tests/validation.cjs
node tests/browser.cjs
node tests/browser-tls.cjs
node tests/profiles.cjs
```

Require zero exit codes. Leave loopback port 9443 free. Keep the lab isolated from external networks. The regression suites include simulated policy and recorded transport tests. The separate mandatory gate is `node tests/direct.cjs`. It automatically enrolls the temporary installation, uses a disposable profile CA and exercises real browser networking. See [Phase 1.1](docs/PHASE-1.1.md) for reproduction, test boundaries and build steps. No system trust changes are required.

To run only the audit listener, supply a lab key and matching certificate with IP SAN 127.0.0.1 from outside the repository. Never disable TLS verification.

```powershell
node audit.cjs $env:LAB_KEY $env:LAB_CERT $env:LAB_TRUST_RECORD $env:LAB_SIGNED_INVENTORY
```

The listener binds 127.0.0.1:9443. The last two arguments are paths to the trusted deployment record and the signed public inventory. The lab authority produces these as `JSON.stringify(issuer.trust())` and `issuer.snapshot()` from the same membership set. Deliver the first through protected administration outside the receiver. It pins the issuer public key and the current list digest. Preserve the exact UTF-8 snapshot bytes without a trailing newline. The automated lab runs keep these in memory. Ctrl+C prints aggregate counters and stops the server. An enrolled client can still submit false observations.

## What the tests establish

The [lab issuer](provision.cjs) is independent of the audit receiver. The [one-shot installer adapter](tests/enroll.cjs) drives only synthetic workers. The tested registration has no sign-in, user prompts or shared secret in the sensor. The issuer is ephemeral and stays outside the package. Do not copy a browser profile or distribute the lab driver to users.

Daily aggregate counts are the default. The optional fourth argument to `audit(tls, keys, limit, true)` enables separate in-memory counters under `sensors`, keyed by the verified installation handle. The CLI keeps this disabled. A shared key context represents an installation across sessions. It cannot measure people or deduplicate physical computers.

See the [plan](docs/PHASE-1.md), [permissions and network contract](docs/LAB-BOUNDARIES.md), [test results](research/reports/SECURITY-TEST-REPORT.md), [limitations](research/reports/TECHNICAL-LIMITATIONS.md), [SBOM](sbom.cdx.json) and [roadmap](ROADMAP.md).
