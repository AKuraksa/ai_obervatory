# 0004 · Profile-bound event signatures

Updated by [ADR 0006](0006-organizational-enrollment.md). Keep P-256 event signatures. Individual profile approval is optional. The receiver now verifies an offline signed inventory at startup.

Accepted for laboratory experiments only. Use WebCrypto ECDSA P-256 with SHA-256 and IEEE P1363 signatures over the exact compact UTF-8 body. TLS remains mandatory. A replayable bearer credential is exposed to the receiver. mTLS worked in Node, but unattended selection and cookie-free Chromium compatibility are unverified.

The independent provisioning harness creates a non-exportable private CryptoKey and a public key inside the extension origin. Only the public SPKI leaves provisioning. Use its SHA-256 digest as a stable credential handle in X-Key, and X-Signature for the signature. The digest hashes a public key, never a user file. An administrator separately approves the public key in the receiver and binds its digest in browser policy. Neither credentials nor policy come from ingest. No shared embedded secret. The handle can link observations at the network edge. Never include it in counts, exports or logs. Review this residual pseudonym before real use.

Rotation requires a new key and independent approval at both ends. Remove the old verifier and policy binding. The CLI currently loads one public key at startup. Rotation tests change the lab verifier map in memory. A compromised client can sign fabricated observations. Software non-exportability does not provide hardware attestation. No MVP approval follows from this ADR.
