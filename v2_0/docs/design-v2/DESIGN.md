# Architecture and decisions

### Objective and boundaries

Self-hosted, transparent discovery of supported AI products and aggregate evidence of use. Start with 200–500 managed endpoints. Model larger fleets as independently keyed installations. Anonymous regular sessions, shared stations and kiosks must work without identifying people or requiring a cloud account. Keep collection opt-in at the organization level with visible notice and a locally verifiable scope for every active component. Never block user work on sensor or server failure. Stop monitoring on absent or invalid authorization. All examples are proposals for isolated, synthetic validation.

### Data flow and trust boundaries

```mermaid
flowchart TB
    A["Independent IT management / signed release"] -->|authorized install or removal only| N["Native collector + local counters"]
    A -->|approved optional edition| B["Managed WebExtension + own counters"]
    A -->|asset label + key binding once| I["Inventory service / separate store"]
    N -->|enrollment proof only| G["Grant issuer / separate host and ledger"]
    B -->|enrollment proof only| G
    G -->|signed public commitments| J["Authorization ledger"]
    I -->|audited revocation via dedicated authority| J
    N -->|fixed HTTPS POST| E["Admission edge / no admin role"]
    B -->|fixed HTTPS POST| E
    E -->|bounded signed frame| V["Independent verifier + commit + receipt"]
    J -->|current membership in transaction| V
    V -->|atomic apply| P["PostgreSQL / protected staging"]
    P -->|closed eligible cells only| R["Publication job / reporting store"]
    R -->|read only| D["Aggregate dashboard"]
    I -->|separate admin origin| U["Fleet inventory"]
```

Arrows represent business data or a narrow administrative operation. Responses are restricted to a signed grant at enrollment and an empty transport response with a fixed receipt on ingest. No native/browser bridge, generic IPC, inbound listener, delegated filesystem API, endpoint control UI or trust in server-provided destinations. A policy signer, grant issuer, release signer and receipt signer are separate principals. The collector does not contain their private keys.

### Small and larger deployments

Build separate Rust binaries from a shared workspace with a reviewed, dependency-light contract crate. Use Axum/Tokio with bounded concurrency, checked SQLx queries and explicit request limits. Run the public edge, trusted verifier, publisher and web readers as different service users. The verifier alone can request aggregate writes. Public listeners have no direct SQL, issuer, inventory, backup or signing credentials. Prefer TLS pass-through to the verifier where compatible. A TLS-terminating edge sees key and counters in transit and can discard data. End-to-end signed frames and receipts limit forgery. Choose a separate management origin, process, keys and restricted management network for inventory. Never send admin cookies to ingest.

For the first isolated Debian target, a single node can test process isolation, memory budget and PostgreSQL. Separate hosts or VM security domains for the issuer, inventory and ingest are required for an isolation claim against server takeover. Sharing a kernel, Docker control, privileged cluster accounts, backups or a hypervisor can defeat logical separation. On small installations an offline commissioning workstation may replace the online issuer if enrollment proof exchange remains independently authenticated. No continuously reachable fleet command server.

For larger deployments, add stateless admission replicas, bounded connection pools, internal load balancing, a standby and independent failure domains. Default one organization per installation. Do not mix tenants in the same store, tokens, replay ledger, cache, key or suppression domain. A shared multi-tenant SaaS is out of scope. See CAPACITY.md before introducing a broker.

| Principal | Allowed data or operation | Denied by deployment and database grants |
| --- | --- | --- |
| Distribution / organization IT | Signed immutable binaries, reviewed static scope, public roots, explicit enable or withdrawal | Public packages containing tickets or private keys, data reads from Observatory |
| Enrollment issuer | Proof and expiring voucher, public key, scope, validity and grant | Counters, hostname, UI, release signing, remote instructions |
| Inventory admin | Non-personal asset label, key prefix, status, module and coarse operational liveness, revocation request | Behavioral rows, raw keys in exports, bulk link by user or host |
| Admission edge | Fixed public endpoints, minimal routing, rate controls | Arbitrary proxy, SQL, file hosting, administration, packet capture |
| Verifier | Validate envelope and membership, request one atomic apply, attest committed digest | Query fleet names, read reports, execute migrations, modify policy, sign arbitrary data |
| Publisher | Read eligible closed aggregate projection and write scheduled snapshots | Inventory, ingress signatures, building arbitrary private slices |
| Report reader | Read only fixed, pre-suppressed snapshots | Base tables, ad hoc SQL, key search, unsuppressed totals |
| Operations and backups | Aggregated health, encrypted backups under separate access | Per-machine behavioral traces, secret dumping, unreviewed restore to production |

### Client policy and enrollment

1. An independent administrator validates the immutable release and scope. No silent enrollment by visiting a site. Choose one explicit build mode. Managed mode requires affirmative policy, purpose, validity and a recognized registry version. Missing policy, an empty object, clock uncertainty, changed scope or failed validation suspends observation immediately. No local fallback. Standalone workstations require separately installed local authority and notice. No mode is activated merely by absence of another.
2. Generate one non-exportable signing identity per installation and generation. Use OS-backed storage where available. Require a supported keystore and proof of possession. An extractable software fallback is disabled pending a separate review. Distinguish API-level non-extractability from hardware isolation. Hardware-backed keys are preferred on sensitive machines. Browser WebCrypto non-extractability does not prevent misuse by the extension itself.
3. Existing authenticated IT tooling authorizes the target independently. Issue one scoped voucher for at most 60 minutes and one key, with atomic binding, replay protection, a one-way token digest and no plaintext logging. A repeated proof for the same key can recover the same valid grant. A different key fails. Deliver through a device-specific ACL and existing management channel. Never use broad GPO, SYSVOL, command lines, browser bundles, shared files or a reusable MSI secret. No authentication by hostname, IP or group membership alone.
4. A separate commissioning action performs proof exchange with the issuer. A bounded signed grant with installation key, expiry, version, audience and scope is the only permitted result. Provision the verifier from authenticated public commitments. Verify grant signature and revocation on every accepted batch. The membership feed is control-plane only, scoped, signed, bounded and freshness-checked. No operational endpoint polls for a policy. Renew with independently authorized enrollment before expiry. Provide offline duration headroom and warn locally when remaining validity is insufficient. Authorization always wins over backlog recovery.
5. Native asset labeling is a separate one-time IT transaction, matching the public key to a pre-approved asset label. Retain the latest label and a minimal audit event for changes. Reject personal names and unconstrained strings, authorize exact asset entries from local inventory. Do not infer identity by DNS. Browser keys stay unlabeled unless explicitly assigned in inventory. Show duplicate names, search, missing labels and status only to administrators. A name is not proof of identity. Never change it from a telemetry packet. Keep the optional coarse device heartbeat in inventory, independent of AI activity. No endpoint name or inventory field in analytics.
6. For the browser, validate feasibility of single-use externally provisioned approval without putting tickets in extension files, page scripts or shared policies. Candidate mode uses a public key commitment generated by an inactive extension, validated via a protected, independently managed per-profile commissioning workflow. Independent manager approves a scoped signed grant bound to that key. The extension sees only the public grant. A temporary visible pairing workflow in a controlled lab is possible. Unattended support for kiosks remains blocked until this mechanism is proven. An unmanaged or reset profile remains inactive. Never add native messaging to work around deployment limitations.
7. Revocation and apply lock the same membership record. A committed revocation blocks later commits. Retain a minimal deny record through the grant lifetime and remove the label as authorized. Revocation alone cannot stop offline observation. Withdraw scope through independent IT tooling too. On local withdrawal detach listeners, deny new work, cancel and invalidate in-flight jobs, clear queues including browser stores, test races and remove the deployment key on retirement. In-flight data already committed is not retractable by cancellation. Normal service stop or authorized repair preserves the encrypted queue. Reassignment and cloning require a new key and grant.

### Inputs and quality of evidence

| Capability | Approved design | Truth boundary |
| --- | --- | --- |
| Windows | Visible low-privilege SCM service with its own restricted service identity, protected key and storage, cancellation-aware work. Compare Rust Windows APIs with C#/.NET under the final identity. | Use signed IT installation receipts, exact OS package identities and approved product aliases. A process observation proves only presence at a sample. |
| Desktop applications | Validate Cursor's signed publisher + reviewed alias and original product, check main MSIX family separately from runtime components, group Ollama variants. Deduplicate per service per observation window. | A display name, path or signature alone is insufficient. No broad process export, command lines, user tree scans, permission escalation or trust on first sight. If verification needs unapproved data, return unavailable. |
| IDE, CLI and local AI | Narrow, signed management receipts for approved extension, package and runtime IDs, opt-in content-free local counters only after review. | Receipt means present. No claim of invocation, inference or AI-generated work from name, port or installation. |
| Linux and macOS | Rust worker with OS-specific least privilege, timer or launch agent, supported protected storage, signed package and uninstall path. | Linux needs guest evidence. macOS remains experimental until independent verification. Never broaden rights to restore parity. |
| Browser baseline | No content script, page permissions or browser integration. Keep a documented gap in the dashboard. | This mode has no evidence of web use. A known application process or network domain cannot supply the missing evidence. |
| Optional browser | TypeScript compiled into a pinned WebExtension. Separate Chrome/Edge release, then verified Firefox or Brave builds. Use a fixed subset of six reviewed HTTPS origins. No dynamic registry or third-party scripts. | Top-level visible work profile only. No private, guest or unapproved profiles. A browser installation is independent of the native key. Safari is deferred. |
| Source integrations | Isolated opt-in projection of service-level aggregate counters by the source owner. Candidate sources include Pi-hole, OPNsense, Wazuh, OpenSearch and Syslog, enterprise provider usage APIs and OAuth audits. | No direct log ingestion, raw DNS, URL, IP, account or prompts. No request interception. No network hit as proof of interaction. Disabled pending a separate contract and review. |

Keep a versioned registry compiled into the release. An origin alias, new service, capability, metric or publisher change requires code review, a signed package, negative fixtures and deployment approval. Use pinned suppliers with a planned overlap for legitimate rotation. A missing, conflicting or unreadable signal produces a local finite reason per capability, such as unsupported, unavailable, denied, invalid evidence or error. Do not emit arbitrary exception text. Group coverage on a separate operational projection only after its own privacy review.

### Browser reliability and meaningful measurement

Use minimal site-specific adapters, with no external messaging and no access to history, tabs listings, downloads, debugging, clipboard, screen, cookies, key events or arbitrary network. Match exact HTTPS origins from the registry. Enforce in the manifest, worker and contract. Treat page structure, data and content-script messages as adversarial. Check extension sender, approved origin, top frame, current document, matching policy generation and bounded schema independently. A page cannot select a destination, key, metric type outside its adapter, or request a signature over arbitrary bytes.

Once per visible document, record one visit and optional permission states through permission-state queries only. A granted capability does not mean it was exercised. A prompt state is not an observed permission request. OAuth grants and revocations require a separate reviewed source. Do not probe by asking for access. Use an allowlisted trusted interaction on a recognized control as evidence of a click. Ignore disabled, synthetic and unrecognized controls. Keyboard submission remains unknown.

For files, inspect only coarse type and size from an authorized user selection. Never read names, paths, content or hashes. Keep only the bounded category and size in memory. Per document and composer, bind an ephemeral selection generation to positive evidence. Selection or drop can produce a single inferred attempt per selected item if still linked to the same visible composer at a trusted send action. Atomically consume the generation on first matched attempt. Clear on removal, replacement, cancellation where observable, route change, document change, lost context, timeout or disable. If ambiguous, omit the attempt. Never infer confirmation. No file identifier crosses the boundary. Test the final shipped extension. A generic selector over a changed interface is insufficient. The optional edition has residual DOM access even under isolated-world execution.

### Console and deployment

Use semantic HTML, owned plain CSS, local icons, server-escaped templates or small typed modules, accessible SVG and tabular alternatives. No Next.js, Tailwind, external CDN, runtime Node or remote analytics. Keep overview, services, interactions, file exposure, permissions, native presence, integration coverage, system health, inventory, deployment and audit views. Gate unsupported sections explicitly. Explain indicators with visible denominators, observation type, provenance, coverage, suppression and historic window. Never name or score people. No free-form query tool, behavioral export by installation, hostname filter in reports, arbitrary HTML widgets or active deployment buttons.

Standard server installation is a prebuilt signed Debian package with systemd. Optional OCI/Compose images must be pinned by digest and built in clean CI. No source builds, SDK, developer toolchain or ad hoc Docker installation on endpoints. Installer preflight verifies trust, ownership, explicit dependencies, free space, role separation, time and restore options. Apply migrations through a dedicated role, record idempotent stage markers and verify schema/grants and synthetic rollback before readiness. Re-run after partial failure without deleting data or regenerating trust. Distinguish liveness, write readiness, publication freshness and last restore test. No public information-rich status pages. Browser distribution and MSI signing are independent of the deployment catalog. Ship offline verification, recovery and uninstall materials.

