# Credential comparison for organizational enrollment

**Laboratory choice.** Keep per-installation ECDSA P-256 signatures and an independent issuer. Organizational authorization can cover a fleet. A browser account, an employee or student identifier and a manual approval for each profile are unnecessary. See [ADR 0006](../../docs/adr/0006-organizational-enrollment.md).

| Criterion | Per-client mTLS | Per-client bearer | Signed events |
|---|---|---|---|
| Experiment | Two distinct ephemeral clients accepted, missing certificate rejected by Node | Same random token accepted twice, rejected after rotation | Chromium signed 40 bodies. Node verified all during replay. Wrong key, absent signature and unknown handle rejected. |
| Impersonation | Private key possession, subject to client selection | Any holder including a compromised receiver | Non-exportable installation key. Compromised browser code may sign false observations. |
| Replay | Requires application deduplication | Token can authorize arbitrary payloads | Original body can be replayed. UUID deduplication and day checks apply. Restart loses the receiver map. |
| Storage | OS or hardware certificate store | Secret vault required. No extension token storage implemented | Worker-origin IndexedDB contains a CryptoKey pair and a grant. Only public key bytes are exported. |
| Provisioning | Separate CA and individual certificate issuance | Separate high-entropy secret delivery | Offline lab authority verifies a fresh challenge and issues a signed grant bound to the sensor key and scope. No shared secret is embedded. |
| Revocation | Remove trust or deny the identity | Remove verifier and distribute fresh secret | Remove public key, sign a new inventory and update the independently pinned digest. Withdraw local authorization separately. |
| Chromium and Firefox | Unattended selection and fetch credential semantics unverified | Possible header transport, secure browser vault unverified | Chromium crypto tested, Firefox deferred |
| Windows, Linux, macOS | Different store and policy procedures need validation | Vault integration differs by OS | Only Windows lab exercised |
| Rollout to 500 or more stations | Certificate and selection policy overhead | Individual secret distribution and replacement | One fleet policy with automated individual grants and batch public inventory. Two installations tested. Scale and operational overhead unmeasured. |

## Separate trust paths

1. A trusted deployment process identifies the installations in scope. The lab [issuer](../../provision.cjs) drives this step using Playwright in clean profiles. Proof of key possession alone cannot establish organizational eligibility.
2. Each installation generates or reuses its own non-exportable signing key. The issuer verifies a signature on a fresh challenge. A separate signature binds the grant to the selected scope and public key digest. The public authority key comes from managed policy or the explicitly assembled local package. Only optional profile scope requires a specific key binding in policy.
3. The authority signs a public inventory. The [receiver](../../audit.cjs) requires a separately protected deployment trust record containing the issuer public key and the SHA-256 digest of the current inventory. It receives no issuer signing key. The sensor accepts no registration, rotation or policy commands through the audit endpoint.
4. To rotate a sensor key, retire the old key, provision a fresh pair, issue a matching grant and deploy the signed inventory with its updated trust record. Reload the lab receiver. Repeating normal enrollment deliberately reuses the existing key. The fleet policy can remain unchanged while the issuer is unchanged. Profile scope requires updating the optional binding.

The lab tests exercise public inventory verification, tampering, foreign issuers and a revised list excluding a key. With a current digest pin, an old signed inventory alone cannot reinstate a revoked key. Rolling back both files or compromising the receiver defeats this protection. A compromised authority can issue unauthorized grants. Protect the issuer, package publisher and trust record separately. Fleet revocation, key recovery, policy propagation and genuine GPO/MDM enrollment still require isolated deployment tests. Operational comparisons are estimates.
