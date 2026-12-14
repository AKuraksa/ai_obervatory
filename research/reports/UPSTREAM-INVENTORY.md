# Upstream inventory

Local snapshots, 2026-12-14. Dates are HEAD committer dates, not maintenance guarantees. All 15 leads matched origin. Tracked status was clean in each clone. No fetch, installation or execution. Paths and module evidence are keyed by directory in COMPONENT-REUSE-MATRIX.md. See LICENSE-COMPATIBILITY.md for license names.

| research/upstream directory | origin | HEAD | Date | License evidence | Root package.json dependency section lines |
|---|---|---|---|---|---|
| AI-Guardrails | https://github.com/mcgraser/AI-Guardrails.git | af2db1f8c05c515cfb7a0e62031920dc300e446d | 2026-10-09 | LICENSE:1-3 | 44, 66 |
| AI-Safety-Guard | https://github.com/luizcruz/AI-Safety-Guard.git | e349bf6ff351cd06d4b87226af22a26dc677d66f | 2026-10-26 | LICENSE:1-3 | 12, 21 |
| aimori | https://github.com/henrimedeiros/aimori.git | 3ab8152d4527473ef5025a16315be610f98ea958 | 2026-11-11 | LICENSE:1-3 | 16 |
| asqav-browser-extension | https://github.com/jagmarques/asqav-browser-extension.git | e07b9409ae0afe88bfee07034443fc7c8e4ae568 | 2026-12-10 | LICENSE:1-3 | 18 |
| aw-watcher-web | https://github.com/ActivityWatch/aw-watcher-web.git | e3a788bcd19f7f8577b521ea5dedc2f51a8e3052 | 2026-12-10 | LICENSE:1-3 | 12, 19 |
| chrome-extensions-samples | https://github.com/GoogleChrome/chrome-extensions-samples.git | 66dd459c998dada5c1b58766825042bb72db5a98 | 2026-12-12 | LICENSE:1-3 | 23 |
| extension-auditor | https://github.com/kashar0/extension-auditor.git | b147faa79237c49191e9f25f9b35ef4bc29b5feb | 2026-05-21 | No root LICENSE | No root package.json |
| offsend | https://github.com/Offsend/browser-extension.git | fdaf050a0da946ea0e1cb9d73f753998f750c893 | 2026-11-19 | LICENSE:1-3 | 37, 53 |
| opentelemetry-js | https://github.com/open-telemetry/opentelemetry-js.git | cbde8e1fdb1788f35c05fbc945e6c98a26800f2e | 2026-12-14 | LICENSE:1-3 | 54 |
| permission-analyzer | https://github.com/LnDas/permission-analyzer.git | 67f5e92e6bfd83d59c4ffe5ceb3cc4d30eb27531 | 2025-06-22 | LICENSE:1-3 | No root package.json |
| playwright | https://github.com/microsoft/playwright.git | dcbcc870499b8c4f05da35d9a52cc9c930cc5b7a | 2026-12-11 | LICENSE:1-3 | 58 |
| safeprompt | https://github.com/Alarpi1995/safeprompt.git | f7abb367e88607f2a0aae0d42314599617dd7173 | 2026-03-11 | LICENSE:1-3 | 37 |
| umami | https://github.com/umami-software/umami.git | 71b7be542490e6b7b342e4cf6873af592fbc1833 | 2026-12-02 | LICENSE:1-3 | 78, 142 |
| webextensions-examples | https://github.com/mdn/webextensions-examples.git | 6d292a996d98b5c0e79d4d7b29dcb767ab38e792 | 2026-12-11 | LICENSE:1-3 | 6 |
| wxt | https://github.com/wxt-dev/wxt.git | 30a1e3ff47dc06e284882d30f4bd99cfed9db622 | 2026-12-13 | LICENSE:1-3 | 18 |

Host repository uses SHA-256 (git rev-parse --show-object-format). README.md:1-2 describes self-hosted discovery. Initial tracked layout comprised README.md, LICENSE and .gitignore. Existing modified .gitignore includes shell fragments at line 1 and around the end of the IDE block. Phase 1 recheck: line 4 ignores research/upstream/ only. Reports are visible to Git. Line 6 ignores ai/ containing the three instructions. Public proposals live under root docs/. Check CI checkout, revision length and provenance tooling against SHA-256 before release. Local origins and dates do not establish remote freshness or authenticity.
