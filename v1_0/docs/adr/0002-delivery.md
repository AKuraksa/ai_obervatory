# 0002 · Outbound delivery

Historical alternative. ADRs 0004 and 0006 supersede the client certificate preference. TLS verification remains mandatory.

Proposed. Prefer individually provisioned client certificates at a self-hosted HTTPS gateway. IT provisions and rotates credentials outside the sensor. Verify automatic selection scoped to the ingestion origin, unattended expiry and revocation without prompts. Block deployment if those tests fail. Shared embedded keys permit fleet-wide impersonation. Interactive enrollment or downloaded policy would expand the protocol.

Strip certificate identity and client headers before validation downstream. The gateway still sees network identity. A successful status can be forged by a compromised receiver. Accept bounded loss, no response-driven policy and no assertion of physical one-way isolation.
