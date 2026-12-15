# Development threat review

See [the 0.2.3 module review](docs/PRIVACY-THREAT-MODEL.md) for additional trust boundaries.

## Phase 2.2

An approved signer pin and immutable distribution media are separate trust inputs. The issuer, installer and local administrators remain trusted. Compromise of a sibling LocalService process can affect key use and queue integrity. Metadata spoofing, local file replacement, sparse observations and stale receipts remain possible. The request nonce lives under administrator-controlled HKLM. Restrict remote registry access. No audit response selects a command or changes timing policy. Stop local authorization before retiring. A revoked grant alone blocks ingestion and cannot notify the endpoint.

## Automated installation delta

The new installation uses independent operator credentials with role and operator audit, optional administrator mTLS and suppression below five different signing keys per daily cell. Per-cell SHA-256 values are pseudonymous and vulnerable to linkage if handles are known. Threshold crossing and differencing remain risks. A compromised console can misrepresent digests. Verify detached release signatures independently. The testing certificate is not an organizational trust anchor.

LocalService is shared with other services. An equivalent process can misuse enrollment material or the non-exportable CNG key. A local administrator can change or remove the deployment. Guest tests must assess access, impersonation, session boundaries and recovery before authorization. The issuer and receiver are separate containers but the host administrator and Docker daemon control both. The root-owned renewal unit must run only from an administrator-protected directory. The private root is never mounted into containers. CRL distribution is public, signed and replayable until expiration. Monitor nextUpdate and offline failures. Only externally approved trust installation is allowed.

| Boundary | Required and technically possible | Actual behavior and local changes | Compromise and residual risk |
|---|---|---|---|
| MV3 | Storage, approved site DOM, audit and enrollment origins. Can access page content. | Writes non-exportable profile key and grant. Emits browser v1 only. | Malicious update could expand collection. Pin packages and audit policy independently. A page can mislead selectors. |
| Windows | Standard-account CNG, local WMI and registry. Token may allow broader process and file access. | Queries only allowlisted names and IT receipts. Writes key and grant. No arguments, process history or directories. | Name spoofing, cross-session effects and stale records. Disable on shared systems pending review. |
| Deployment | IT administrator can change software and policies. | Copies explicit files, sets policy and supplies unique tickets. No resident installer. | Compromise can replace all clients. Use signed, reviewed releases and independent GPO or Wazuh checks. Local admins can remove sensors. |
| Issuer | Dedicated signer and small ticket ledger. | Verifies possession, atomically binds an expiring ticket to one digest and signs a fixed grant. | A stolen unused ticket can be raced. A compromised signer can mint identities. Require protected per-install channels and signer rotation. |
| Ingestion and database | DB owner of application tables. Network peer IP visible. | Validates bounded messages, records receipts, inventory and counters. No signing key. | A stolen client key can fabricate signed observations. Receiver compromise exposes or falsifies counters, revocations and audit records. Inbound responses cannot legitimately execute code on sensors. |
| UI and proxy | Privileged session tokens, management listener, TLS keys at proxy. | Reads aggregate rows, administrator can revoke. Applies role checks on server. | Shared role keys limit attribution. XSS, logs, backups or host compromise could disclose small cohorts. CSP allows inline code for Next. No per-person reporting. |

## Release findings

- High · No verified fleet eligibility courier, signed production channel or tested device rollout. Captured eligibility before redemption can authorize the wrong key. Same-account multiple browser profiles cannot share a ticket.
- High · Shared role keys, no MFA, no immutable audit trail and no small-group suppression. Authority replacement requires new grants. Data misuse and indirect identification remain material.
- High · End-to-end infrastructure validation, live policy and Windows least-privilege testing are outstanding. In-process ingestion and management share a failure domain. No production network isolation assessment.
- Medium · In-memory quotas reset on restart. Valid but malicious sensors can exhaust capacity. No device attestation, distributed rate limiting or verified 500-client baseline. Short-lived process samples and click signals are imperfect.
- Medium · Database owner privileges, internal plaintext links and mutable base image tags require hardening. Lockfile coverage excludes OS image internals. No external penetration test.
- Medium · No automatic expiry of revoked tombstones, backup copies or issuer ledger files. Administrators need custody and deletion procedures.

A forged, duplicate or stale event must never increment a count. Distinct signed IDs can still describe the same action. Correlation is deliberately absent. An unsupported module or absent sample must never be treated as evidence of inactivity.

## 0.2.4 inventory exception

This section supersedes earlier blanket exclusions of device labels for the platform only. Authorized native clients can send one short hostname in separate signed headers. The receiver checks the sensor key, event UUID, timestamp within five minutes and label syntax before updating current inventory on a fresh receipt. A signature identifies the reporting key, not the physical machine. Administrators may name unlabeled sensors manually. A native report takes precedence. The name is cleared on revocation. Protect database backups and exclude request headers from proxy logs. Use non-personal asset labels only. No hostname in event bodies, viewer reports, URL filters or behavioral dimensions. See docs/FLEET-DEPLOYMENT.md.
