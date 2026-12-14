# Phase 2.1 · Development gate

**NO-GO for fleet, pilot or production.** See [operator instructions](../platform/DEPLOYMENT.md), [decision](adr/0008-deployment.md) and [threats](../THREAT-MODEL.md).

The original setup required manually bootstrapping a CA, issuer process, ticket handoff, role secrets, per-user runtime, browser identity and console. The new path automates the host-owned pieces and keeps approval and private ticket delivery out of the audit service. Never reuse the same volume or endpoints with the previous lab. The guest runner expects empty snapshots.

## Local verification

- Built the self-contained Windows x64 runtime with .NET SDK 8.0.427 and verified the Microsoft and NuGet.org signatures on the MIT runtime package. Built an embedded-cabinet MSI using WiX 3.14.1. Static ServiceInstall inspection found automatic start, LocalService and --service. ICE validation was not run. No Windows service was installed.
- Next and TypeScript builds passed. Real loopback HTTPS and synthetic .NET signing, PGlite restart, deduplication, rotation, revocation, retention and eleven console pages passed in the existing test harness. No real machine inventory was used. MV3 passed with substituted fetch and Node TLS. Direct Chromium TLS remains blocked from Phase 2.
- Security, 29 validation, two coverage and lab packaging regression tests passed. The new five-key test passed. Bash, PowerShell and Compose YAML syntax checked. These checks do not prove installation.
- Load test used 500 independent P-256 keys, 16 concurrent runners, 500 visits, 2,000 permission states, 333 clicks and 50 selections. 2,883 signed operations accepted, matching counts and active keys. Local HTTPS with pooled connections and in-memory PGlite took 14.620 seconds including synthetic enrollment work. Per-request p95 was 152 ms. No WAN, real PostgreSQL or 500-device claim.
- Lab signing exercise covers the digest list and altered-input rejection. No Authenticode or extension store signatures. Browser examples use reserved addresses and generated public keys. Offline preparation excludes images. The old demonstration and account mode are separate from the new deployment path.

## Outstanding acceptance criteria

High: guest lifecycle, Windows reboot without logon, protected machine-key and ticket custody, revocation and re-enrollment on real systems, direct browser TLS and managed distribution, verified images, approved production signing, independent review of credential isolation, and a complete offline image kit. No middleware should be deployed to real machines yet.

Medium: Debian 12 Compose v2 availability, partial install recovery, external PKI renewal, scoped recovery and rollback, browser policy diagnostics, device account targeting, small-cell differencing, LocalService sharing and administrator mTLS binding. The prepared VM runners cover subsets only. Clean VMware trials, real PostgreSQL, Docker, Nginx, service start/repair, reboot, upgrade, network fault injection and restoration remain NOT TESTED. Docker and a Linux guest runtime were unavailable locally.

## Rebuild on a trusted Windows build station

Use the existing Windows build first, then publish the service with `dotnet publish platform/windows/Endpoint.csproj -c Release -r win-x64 --self-contained true --source LOCAL_VERIFIED_FEED -p:RuntimeFrameworkVersion=8.0.33 -p:DisableTransitiveFrameworkReferenceDownloads=true -o platform/dist/native`. Include LICENSE.TXT and THIRD-PARTY-NOTICES.TXT from the verified runtime NuGet package there. Run `node platform/ops/msi.cjs PATH_TO_VERIFIED_WIX`, `node platform/ops/sbom.cjs` and `node platform/ops/distribute.cjs` from the repository root. Set MSI_VERSION to an increasing three-part version for upgrades. The last step creates a disposable lab signature. Use independent signing infrastructure for releases.

## Changed paths

```
docs/adr/0008-deployment.md
docs/PHASE-2.1.md
platform/sbom.cdx.json
.gitattributes
install.sh
platform/DEPLOYMENT.md
platform/app/catalog-files.ts
platform/app/download/route.ts
platform/ops/account.sh
platform/ops/browser.cjs
platform/ops/distribute.cjs
platform/ops/maintenance.sh
platform/ops/msi.cjs
platform/ops/offline.sh
platform/ops/pki.sh
platform/ops/registration.yaml
platform/test/load.cjs
platform/test/privacy.test.cjs
platform/test/server-vm.sh
platform/test/windows-vm.ps1
platform/windows/Diagnose.ps1
platform/windows/Provision.ps1
platform/windows/Service.cs
CHANGELOG.md
PRIVACY.md
README.md
ROADMAP.md
THIRD_PARTY_NOTICES
THREAT-MODEL.md
platform/Dockerfile.dockerignore
platform/README.md
platform/app/page.tsx
platform/issuer.cjs
platform/migrations/001.sql
platform/ops/nginx.conf
platform/ops/release.cjs
platform/ops/sbom.cjs
platform/server/main.ts
platform/server/store.ts
platform/test/console.cjs
platform/windows/Program.cs
```
