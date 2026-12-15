# AI Observatory 0.2.3 | Technical release report

## Decision

Conditional GO for isolated synthetic acceptance only. NO-GO for organizational pilot and production. All real VMware acceptance of 0.2.2 and 0.2.3 is deferred to [Phase 2.4](PHASE-2.4-ACCEPTANCE.md). The operator's prior 0.2.1 observations are historical evidence only. No operational endpoint was monitored.

## Baseline and design

Before changing software, reviewed the existing signed path, service lifecycle, deployment and privacy controls. Re-ran the original security, validation, coverage, browser, .NET, platform, demo and MV3 suites. Baseline passed seven platform tests and eight MV3 test events. Reviewed AI-Safety-Guard plugin/src/platforms.js and Offsend src/core/adapters/registry.ts plus the two candidate form adapters. Used the concepts of bundled exact origins and isolated service-specific controls. Avoided upstream keyboard handlers, arbitrary page traversal and remote rules. No upstream source files copied or executed. Reused existing Playwright, Node crypto, Windows CNG, Nest, PostgreSQL and Next. No new dependency installation.

[Semantics](OBSERVATION-SEMANTICS.md) defines the additive v3 projection and compatibility. [Capability matrix](MONITORING-CAPABILITIES.md) describes the seven modules and references. [Privacy review](PRIVACY-THREAT-MODEL.md) documents threats and residual risks. One release registry supplies browser matches, CLI identifiers, network allowlist, Unix validation and dashboard descriptions. Windows retains its compiled matching tables with a parity test. Release 0.2.3 sensor packaging adds six permission descriptors and two conservative form adapters without changing the historical root fixture sensor. Browser job limit 48, three attempts with jitter for transport failures only, no durable browser queue. Do not equate transport delivery and service activity.

Windows retains the 256-record queue, existing LocalService and immediate local request. It checks versioned IDE manifests and exact npm identifiers. Optional local publisher pins require a matching signer and cache-only WinVerifyTrust. Without an administrator pin, forged matching metadata remains possible and untrusted. Publisher status is never exported. There is no unrestricted process subscription. Short-lived applications may fall between samples. No CLI process count can be justified from a generic runtime.

The nonprivileged Unix implementation uses Node core APIs with OS service integration and software P-256 keys. A separate network deployment consumes only an approved positive summary, once per file modification, with no appliance credentials. Unix records expire on the next authorized load after 24 hours, with at most 256 records, 32 deliveries per cycle, atomic rename and bounded exponential backoff. A failed submission cannot change collection policy. Recovery assumes the service account retains its private directory. Existing CRL must be refreshed privately. macOS ships an untested LaunchAgent template. No cross-platform parity claim.

The console retains eleven sections, per-source rows, module version and latest published observation. Production-shaped composition preserves five-key daily suppression. Legacy development tests deliberately run unsuppressed on isolated data only. Artifact publication in the lab includes both sensor kits. Release signing uses the original pinned certificate. Neither the MSI nor browser packages have production signatures. SBOM covers application dependencies, not the guest OS, Node executable or container layers.

## Reproduction and evidence

On the reviewed development checkout with Node 24, OpenSSL, .NET 8, WiX and isolated Playwright available, use these commands from root with PW_MODULE and OPENSSL pointing to the approved tools. The checkout already had dependencies. On a clean reviewed checkout use npm ci --ignore-scripts in platform.

```powershell
node tests/security.cjs
node tests/validation.cjs
node tests/coverage-research.cjs
node tests/browser.cjs
dotnet build platform/windows/Endpoint.csproj -c Release --configfile platform/windows/NuGet.Config
dotnet publish platform/windows/Endpoint.csproj -c Release -r win-x64 --self-contained true --source .npm/feed -p:RuntimeFrameworkVersion=8.0.33 -p:DisableTransitiveFrameworkReferenceDownloads=true -o platform/dist/native
tar -xf .npm/feed/microsoft.netcore.app.runtime.win-x64.8.0.33.nupkg -C platform/dist/native LICENSE.TXT THIRD-PARTY-NOTICES.TXT
node platform/ops/msi.cjs .npm/wix
platform/dist/native/Endpoint.exe --self-test
Set-Location platform
npm run build
$env:ENDPOINT_TEST='1'
$env:CONSOLE_TEST='1'
node --test test/*.test.cjs
node demo.cjs --check
node test/mv3.cjs
node --test test/modules.test.cjs test/privacy.test.cjs
node test/load.cjs
node ops/sbom.cjs
```

* Regression results included security controls, 29 validation and two coverage tests, 40 intercepted legacy browser requests replayed over TLS, all eleven console sections for both roles, synthetic .NET HTTPS with signed CRL, rotation and duplicate receipts. Build and self-contained MSI creation succeeded. Synthetic self-test covered name mismatch, unrelated metadata, IDE fields, restored event identity, expiry and queue cap.
* The platform suite passed ten tests at integration time. After adding packaging and registry checks, the focused suite passed five module tests and one expanded privacy test. Structural adapter fixtures used a simulated DOM, including cancellation, repeated selections, duplicate dispatch, untrusted events, missing form evidence, size boundaries and extra fields. Managed and local browser builds had the same extension ID for the same key. Real Chromium MV3 worker registration and signing with intercepted fetch and Node TLS replay accepted ten events and survived restart. No direct browser TLS or live AI service claim.
* The 500-key test used a loopback HTTPS receiver, 16 concurrent workers, 200 browser, 100 Windows, 100 Linux and 100 network keys. Fifty sampled senders wrote a body to disk, paused, reloaded and replayed it to simulate disconnection, restart and uncertain acknowledgement. No OS reboot or real network outage. Two in-memory PGlite runs both produced 1,483 unique increments, 50 duplicate acknowledgements and zero rejected valid writes. Final elapsed 16.365 s, 90.62 unique events/s, p50 114 ms, p95 346 ms and p99 833 ms. Process user/system CPU 8.063/2.250 s, ending RSS 418,267,136 bytes and measured growth of three relations 802,816 bytes. First run 79.75 events/s. This single process includes sender and receiver and is unsuitable for production sizing. PostgreSQL execution was unavailable. The empty-database command in acceptance step 34 exercises the pg driver.
* Capacity illustration per day at 500 installations and 48 cycles each, assuming one item per channel each cycle, gives 24,000 coverage, 24,000 desktop, 24,000 IDE, 24,000 CLI and 24,000 local samples. Ten browser visits with six snapshots, five clicks and two file signals per installation add 38,500. One network key with six positive hosts per cycle adds 288. Provider volume zero. These are assumptions. At ten-second lab intervals the cycle multiplier is 180. Never apply the lab interval across a fleet. Ingestion retains the existing 180 per-key and 60,000 global request limits per minute, configurable daily retention and short receipt window.

## Delivery and open gates

Use platform/dist/observatory-lab-0.2.3.zip and its .sha256 file. Follow platform/DEPLOYMENT.md and the joint runbook. For approved rebuilds point LAB_SIGNING_DIRECTORY to the existing protected signer and pass its passphrase on standard input to node ops/distribute.cjs. Run node test/release.cjs with the independent PEM file digest. Never sign from a guest. Revoke a lost signer through the independent distribution channel.

Windows install, stop requests and publisher pinning, Linux systemd, Unix enrollment, macOS code signing and bundle coverage, real IDE and CLI installations, genuine app accuracy and short lifetime measurements, appliance feeds, provider entitlement, browser policy deployment, container builds, restore and PostgreSQL performance are NOT TESTED. The provider interface is synthetic only. Unsupported file confirmation, active inference, CLI launch attribution and extension activation remain out of scope until reliable, minimally invasive evidence exists. No weakening of TLS or local authorization is acceptable to close these gates.
