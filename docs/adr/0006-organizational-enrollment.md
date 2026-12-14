# 0006 · Organization-authorized sensor installations

Accepted for the isolated Phase 1.1 lab. This replaces the mandatory profile check in [0005](0005-policy-gate.md) and the individual key approval procedure in [0004](0004-profile-signatures.md). Keep P-256 event signatures and strict HTTPS validation.

## Decision

The organization chooses a deployment group. Each installation generates its own signing key without a user account, enrollment prompt or individual administrator approval. The same authorization model applies to employee or student computers, teaching labs, shared workstations and kiosks. A regular browser session may be anonymous, local, domain-authenticated or shared. The extension does not inspect that distinction.

An installation is one instance of the extension with persistent local key storage. Several people may use it. A device with multiple browser data directories may contain several installations. A reset may create a new key. Never count people, infer attendance or join installations through device fingerprints.

## Three ways to authorize

| Mode | Organizational decision | Required local evidence |
|---|---|---|
| Fleet | Deploy the managed package and one group policy through GPO or MDM. Use `Enabled=true`, `Scope=fleet` and `Authority` equal to the issuer's Base64 P-256 SPKI public key. Omit `ApprovedKey`. | A non-exportable signing key and matching issuer grant for `fleet`. All targeted installations can use the same public policy. |
| Local | An independently trusted installer builds a local package pinned to the issuer's public key in `deployment.js`. Managed settings must be empty. | A separate signed `local` grant for this installation. The public package alone grants nothing. |
| Optional profile restriction | Apply `Enabled=true`, `Scope=profile`, the issuer public key and `ApprovedKey` equal to the selected installation's lowercase SHA-256 SPKI digest. | A matching key and signed `profile` grant. This scope can narrow a deployment when personal and work profiles share a device. |

Use the standard package with its empty local trust anchor for fleet deployment. Missing policy cannot activate a fleet key through local mode. Any nonempty managed policy takes precedence over local settings. Disabled, incomplete, unrecognized or contradictory settings deny observation. A policy change aborts active listeners and pending sends. Reload the page after a new authorization. If a local grant is still installed, clearing a temporary managed override may restore local authorization. Remove that grant and package to decommission the installation.

## Enrollment and audit are independent

1. The installer targets a device group authorized by the organization. The separate issuer generates a fresh 32-byte challenge. The lab represents this boundary with [provision.cjs](../../provision.cjs). Its temporary issuer key belongs to the test process and never enters a sensor or audit request.
2. The [offline lab adapter](../../tests/enroll.cjs) provides the `prove` and `install` operations. WebCrypto creates or reuses a non-exportable P-256 private key in extension-origin IndexedDB. The worker signs the challenge with the `obs-proof-v1` prefix. Only the public key and proof leave the worker during enrollment. Proof of possession alone cannot establish that the organization approved the device.
3. After verifying the proof, the issuer signs a grant covering `obs-enroll-v1`, the scope and the public key digest. The installer checks the digest again before saving the grant beside the key. [identity.js](../../sensor/identity.js) verifies the grant against the appropriate public anchor before observation and delivery.
4. The issuer signs the sorted list of sensor public keys with the separate `obs-inventory-v1` prefix. A protected deployment channel supplies a trust record containing `publicPem` and `inventoryHash`. The latter is the lowercase SHA-256 digest of the compact JSON array of sorted public keys. [audit.cjs](../../audit.cjs) verifies both the signature and the pinned digest at startup. The receiver has no enrollment, policy or command endpoint.
5. To rotate or revoke, withdraw the old local grant or policy and replace both the inventory and the trust record through the independent deployment process. Restart the lab receiver to load the replacement. Reissue keys after an image reset. Never distribute a snapshot of an enrolled profile.

## What this establishes

The lab demonstrates automatic registration of distinct keys under one simulated fleet policy, optional key restriction, and a separate local deployment path. Playwright drives a disposable worker during installation. It is a test instrument with broad access, unsuitable for installation on real user machines. The lab has no resident agent, inbound sensor API or network provisioning channel. The only application traffic from the running sensor is its outbound audit POST.

For an actual rollout, validate an authenticated, noninteractive installation channel independent of the audit service. GPO or MDM would distribute the extension, public policy and one-time installation task. A separate authority must enforce group eligibility before issuing grants. A standalone installer needs equivalent distribution integrity and an authorized enrollment channel. The issuer signing key must stay off endpoints. The prototype does not implement these enterprise delivery systems. Actual Chrome and Edge deployment testing remains open.

## Trade-offs

- Fleet authorization permits personal activity in an enrolled shared context. Require visible notice, a clear coverage policy and review for students, minors and small groups. Separate profiles remain optional.
- The receiver sees a stable pseudonymous key handle. Service totals are the default. Optional per-sensor totals stay in memory and require explicit enablement. Authentication does not establish a person's identity, the purpose of an action or the truth of an event.
- Non-exportability limits routine key export. It does not prevent misuse by compromised software or guarantee unique hardware. The receiver rejects a stale inventory when the pinned digest is current. Grants have no expiry. Protect the issuer and independently deployed trust record against tampering and rollback. See [threat model](../LAB-BOUNDARIES.md).
- No identity provider, reusable fleet secret, privileged resident service or remote control is required by this design. An unattended new installation must remain silent until it obtains explicit authorization.
