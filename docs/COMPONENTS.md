# Phase 1.1 update

The 0.1.2 enrollment experiment adds only first-party code. The Node [lab issuer](../provision.cjs) uses built-in cryptography. The [installation adapter](../tests/enroll.cjs) uses the already reviewed Playwright installation only for synthetic profiles. Neither the issuer nor its installation adapter ships in the sensor. The deployable input in the test build is only a public SPKI anchor. The test issuer signs grants and public inventories under different domain prefixes. No production enrollment infrastructure is included.

No new third-party runtime or install. Node built-ins now include crypto and SQLite for signatures and disposable test provisioning. The Chrome trust metadata format is referenced in the [reproduction plan](PHASE-1.1.md). No upstream implementation was imported. Automation references actions/checkout v4.2.2 (MIT) and actions/upload-artifact v4.6.2 (MIT) by immutable revision in the workflow. These CI-only services are outside the direct lab runtime SBOM. Review action bundles and runner image before enabling CI. No GitHub workflow execution was performed.

# Phase 1 provenance

No upstream code, assets or packages were copied into the product. All extension, receiver and test sources are original. No installation, upstream build, lifecycle scripts or dependency downloads were run. The lab uses pre-existing local tools. The [CycloneDX inventory](../sbom.cdx.json) covers direct tools and runtime, without a transitive binary audit.

| Component | Origin and review | Access |
|---|---|---|
| Node.js 24.22.1 | Existing Playwright driver runtime, MIT with bundled notices | Executes local scripts, reads explicit TLS inputs, binds loopback and launches test tools |
| playwright-core 1.64.0-beta-1791568591000 | Microsoft Playwright driver package inside Python distribution 1.64.1. Checked package.json, entry point, LICENSE, NOTICE and browser revision mapping. No package lifecycle scripts declared. Apache-2.0 | Test process only, controls a disposable profile, local interception and synthetic input |
| Chrome for Testing 156.0.8078.4 | Existing Playwright cache revision 1248. Browser distribution and third-party terms apply. No redistribution | Sandboxed test browser with temporary profile, no default profile |
| OpenSSL CLI 4.1.0 | Existing Git for Windows tool, Apache-2.0 | Test-only ephemeral CA, server and client keys under a unique temporary directory |

Tool identities are local metadata, without independent binary attestation. Do not redistribute tools on this basis. No external runtime dependencies in the extension. The receiver uses Node built-ins and the same original validator as the worker.

Design references at the revisions in [the inventory](../research/reports/UPSTREAM-INVENTORY.md) include AI-Safety-Guard plugin/src/platforms.js for mapping, Offsend src/core/adapters/{chatgpt,claude,gemini,copilot}/index.ts for public DOM landmarks and adapter separation, and Umami src/app/api/send/route.test.ts for rejection cases. No implementation imported. WXT would introduce a build graph for four static adapter declarations. Plain MV3 needs no lifecycle framework or generated bundle. Reconsider WXT for multi-browser packaging. No runtime upstream checkout is needed.
