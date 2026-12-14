# Phase 1.2 • AI beyond the browser

**Recommendation.** Keep the browser sensor independent. First trial aggregate inventory exports from existing management systems and aggregate provider reports. Defer a Windows service. A service would still miss remote IDE sessions, browser semantics and the difference between an idle application and a submitted prompt. No new collection permission is granted by this report.

## Evidence matrix

This is documentation research plus offline contract tests. No named application, tenant, DNS database, real workstation or IDE was inspected. Product examples are candidates, not verified executable names or identifiers.

| Surface | Candidate interface and maximum evidence | Limits and disposition |
|---|---|---|
| Web AI | Existing Chrome and Edge adapters observe a page, send click, selected file category or permission snapshot. | Click is inferred intent. File outcome remains unknown. No private modes, embedded web views or native clients inferred. |
| Desktop ChatGPT, Claude, Copilot, Cursor, Windsurf | A managed package record supports installed status as of inventory time. Optional [Wazuh inventory](https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/available-inventory-fields.html) should reduce to an approved product family count at source. | Portable copies, app aliases, per-user packages and stale removals create gaps. Never import full packages, endpoint identifiers or raw process records. First candidate for a synthetic export. |
| Windows runtime | [.NET process lookup](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.getprocessesbyname) can match a named process. At most report presence in a sampling window. | A name can collide or be spoofed. Idle helpers and auto-start are common. Multiple child processes must not multiply counts. No paths, memory, process arguments, PIDs, windows or owner names. Defer local sampling pending separate review. |
| VS Code, including Copilot, Cline, Continue and Roo Code | [CLI inventory](https://code.visualstudio.com/docs/configure/command-line) supports extension listing and profile scope. Use a synthetic list and exact reviewed publisher/extension identifiers in a future source-side filter. | Full lists reveal unrelated tools. No invocation of user-installed binaries, profile enumeration, workspace reads or raw ID export. Local inventory cannot establish remote SSH, containers or WSL state. Disabled and enabled extensions can both be present. |
| Visual Studio | [VSIX identity metadata](https://learn.microsoft.com/en-us/visualstudio/extensibility/vsix-extension-schema-2-0-reference?view=vs-2022) can identify a package. Prefer an existing deployment report scoped to managed IDE instances. | A package manifest alone proves neither installation nor activation. Bundled components need a separate mapping. Never inspect solution or project files. |
| JetBrains IDEs | [Plugin descriptors](https://plugins.jetbrains.com/docs/intellij/plugin-configuration-file.html) supply plugin identifiers. Start with a synthetic admin inventory export. | No recursive search or archive reading on endpoints. Disabled, bundled, remote and version-specific plugins require separate validation. |
| Claude Code, Codex CLI, Gemini CLI | A managed package may establish installation. A dedicated binary may be observable briefly. | Generic node, python, shell and Java hosts are ambiguous. Never disambiguate by command line, terminal history, environment, cwd or script content. Unknown if no independent source. |
| Ollama, LM Studio, GPT4All | Package or process presence only. [Ollama running models](https://docs.ollama.com/api/ps) illustrates the difference between a loaded model and inference. | Reject model enumeration and local port discovery. Model names, digests and custom labels may be sensitive. Offline inference can leave no network evidence. |
| Direct APIs, internal tools and scripts | A provider's reviewed aggregate request counter can measure requests in the covered tenant. [GitHub Copilot usage metrics](https://docs.github.com/en/rest/copilot/copilot-usage-metrics) offer aggregate reports alongside more granular options. | Keep these optional. Require existing entitlement and least privilege. Avoid per-user exports, raw download links, tokens and project identifiers. Report delayed/missing data as unavailable. One request need not represent one person or one interaction. |
| DNS and network | [Pi-hole query storage](https://docs.pi-hole.net/database/query-database/) and [OPNsense Unbound](https://docs.opnsense.org/manual/unbound.html) are potential sources for independently approved resolver-side daily counters. | No raw queries, IPs, packets, SNI streams or browsing history. Background updates, caching, shared domains and encrypted or external DNS limit attribution. Never infer service use, upload or process from a lookup. Defer until privacy review. |

## Distribution and trust

[Chrome](https://support.google.com/chrome/a/answer/6306504), [Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/extensioninstallforcelist) and [Firefox](https://firefox-admin-docs.mozilla.org/reference/policies/extensionsettings/) document managed installation. [Brave](https://support.brave.app/hc/en-us/articles/360039248271-Group-Policy) documents group policy. None of those links establishes that this exact extension works with a given distribution channel. Verify signing, store or self-hosting eligibility, OS management prerequisites, update origin, extension ID stability and removal on each target. Firefox needs separate background, managed storage, signing and permission tests. Brave needs its own packaging and policy tests. Do not equate the lab's managed settings with managed installation.

Use visible GPO/MDM distribution or an authorized local installer. The organization must independently enroll each installation. Preserve default denial, a non-exportable signing key, separate revocation and no browser sign-in. Privileged local administrators can change local settings. Use separately managed compliance checks and explicit, reversible removal. Never implement hidden persistence. A missing heartbeat or event is insufficient evidence of tampering.

## Proposed data boundary

An approved source administrator would reduce evidence inside that source's trust boundary. A separately enrolled, read-only exporter could later sign a closed aggregate schema and POST to a distinct ingestion route. No credentials in the browser or receiver, no response commands, no joins to installation keys, and no global person or device deduplication. Never mix provider totals with browser interactions. Show separate daily units for reporting installations, sampled presence, lookups and provider-defined metrics. Show coverage window, missing feeds and denominator separately. Suppress small cells and overlapping differencing queries before release. Define thresholds and retention in privacy review.

The [offline exercise](../../tests/coverage-research.cjs) tests only a four-field reduced projection and the distinction from browser v1. Run `node tests/coverage-research.cjs`. Its sample vocabulary and counters are synthetic. It cannot certify what a source collected, prevent lying exporters or prove anonymity. No v1 change, new dependency or production data path.

## Guest acceptance before any new source

| Controlled input | Expected result |
|---|---|
| Empty export, old export, missing export | Distinguish zero in a complete snapshot from stale and unknown. |
| Cursor installed but closed, idle, then stopped | Inventory unchanged. Presence follows sampling only. No interaction. |
| Copilot disabled, unrelated extension, second synthetic IDE profile | Count only scoped presence. No profile IDs or generated code. Unknown outside scope. |
| Generic CLI host, brief process, offline model | Ambiguous or missed signal remains unknown. No terminal or model inspection. |
| Resolver prefetch, repeated cached load, alternate resolver | Lookup count follows resolver evidence alone. No attribution to a browser. |
| Duplicate provider day, revoked exporter, injected extra field | Idempotent import, denied source, strict rejection. No raw payload in logs. |
| Shared kiosk reset and browser removal | New enrollment required. No cross-session linkage or implication of misconduct. |

All guest cases above remain pending. Reads of installation metadata outside a managed export require a documented exception and explicit approval first. No additional service is justified by the current evidence.
