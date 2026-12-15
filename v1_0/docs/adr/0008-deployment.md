# 0008 · Deployment authority and least privilege

Development decision superseding the nonresident-only recommendation of 0007 for Windows. The operational requirement is unattended startup without logon. MSI installs a visible SCM service with no inbound interface. Installation requires administrative rights. Sampling runs under [LocalService](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account) with a dedicated logical CNG identity in that account's profile, without user impersonation or LocalSystem. LocalService is shared, so this is not process-level key isolation. Existing WMI name filters, receipt keys and event vocabulary are unchanged. No interactive-user directories are enumerated. Shared station counts represent installations.

Prefer authenticated, device-specific MDM delivery or an AD computer-account-protected deployment job. A policy establishes scope but cannot itself prove possession. Only a fresh per-install voucher and key proof authorize a grant. A broad enterprise certificate alone might authorize unintended devices. Direct device-certificate enrollment is deferred until certificate purpose, eligible OU policy, revocation and renewal can be independently verified. Signed membership is checked on every observation. The separate issuer owns the ledger. Revocation of an observation key remains local to the receiver.

MSI building uses the external [WiX 3 toolset](https://github.com/wixtoolset/wix3/blob/master/LICENSE.TXT) under MS-RL. Release archive hash cross-checked against [MongoDB's build pin](https://github.com/mongodb/mongo/blob/master/MODULE.bazel). The unsigned binaries require an isolated build host. No MSI custom monitoring action or user credentials. No self-update. The operator distributes all updates separately.

Prerequisites are classified as follows.

| Class | Responsibilities |
|---|---|
| Automated | Resource and port checks, package attempts, database initialization, keys, separate issuer, local CRL generation, health checks, build and MSI tables |
| Enterprise channel | Per-device eligibility, policy and package distribution, trust rollout, service recovery settings, compliance and removal |
| Operator decision | Guest selection, address, release approval, policy scope, initial administrator, PKI choice, retention and restore authorization |
| External trust | Distribution signing, approved client certificate CA, browser stores or authorized feed, package mirrors and machine identity |

The deployment catalog only streams files matching its local allowlist and approval record. It has no endpoint command or ticket operation. An administrator must still verify the release signature against independently obtained trust.
