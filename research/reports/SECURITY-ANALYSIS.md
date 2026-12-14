# Security analysis

Design review only. Evidence includes asqav-browser-extension src/background.js:408–417 (POST options), AI-Safety-Guard plugin/src/background.js:79–85 (rules download) and aimori extension/background.js:71–78 (sender handling), pinned in the inventory. No exploit, runtime or dependency scan performed.

| Threat and boundary | Required control | Residual risk and test |
|---|---|---|
| Malicious site to sensor | Isolated world, no external messages, trusted events, structural allowlist, verify extension sender, top frame and exact origin at worker. Derive service there. | Genuine clicks can be manipulated. Test spoofed controls, frames and event floods. |
| Compromised receiver | Fixed HTTPS POST, redirect error, no cookies, referrer, body reads, command parser or policy endpoint. Bound timeout. | Server sees metadata and can lie about delivery. Test malicious bodies, slow streams and redirects. |
| Compromised build | Pin dependencies and CI actions, review install scripts, enforce packaged code only, two reviewers for permission changes, SBOM, signatures and reproducible comparison. | Trusted update can still exfiltrate. Inspect generated bundle and capture all egress. |
| Forgery and replay | Per-install mTLS, rate limits before identity stripping, strict schema and atomic ID deduplication. Revoke at gateway. | Valid compromised clients can fabricate counts. Exercise duplicate races and invalid certificates. |
| Admin misuse and linkage | Separate roles, no event browser, audit access and exports, suppress rare cells and complementary totals. | Privileged operators may correlate gateway traffic. Test role bypass and subtraction. |
| Accidental collection | Typed projection at source, no raw logs or crash dumps, reject extra fields. | Dependencies may read before projection. Instrument forbidden getters with synthetic canaries. |
| Local queue exposure | Worker-only storage, short expiry, no sync, erase on acknowledgment or reset. | Local privileged access remains possible. Inspect restart and expired records. |
| Resource exhaustion | Cap callbacks, queue, request size, concurrency and retries. Drop monitoring work under pressure. | Under-count during outage. Test saturated storage, burst and offline browsing. |

On incident, disable via normal IT deployment, revoke credentials, isolate ingestion, expire affected data and review audit records. Never add a remote kill channel.
