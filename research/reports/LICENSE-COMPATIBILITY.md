# License screening

Host LICENSE:1–4 identifies Apache-2.0. Preserve it. Evidence keys are the local directories, HEADs and license lines in UPSTREAM-INVENTORY.md. This is a conservative distribution decision based on root texts, not legal clearance of individual assets, patents, dependencies or version options.

| Projects | Working decision for an Apache-2.0 release |
|---|---|
| AI-Safety-Guard, permission-analyzer, wxt, umami | MIT. Retain copyright and permission text with copies or substantial portions. Review bundled dependencies separately. |
| offsend, chrome-extensions-samples, opentelemetry-js, playwright, AI-Guardrails | Apache-2.0. Supply license, mark changed files, retain applicable notices and attribution including relevant NOTICE material. Check patent and trademark boundaries. Playwright has root NOTICE. AI-Guardrails NOTICE:1–6 references TERMS.md:19–27, which addresses Apache priority. Review supplementary terms and model rights before considering any import. |
| aw-watcher-web, webextensions-examples | MPL-2.0. Keep covered files and modifications under MPL, preserve notices and make corresponding covered source available on distribution. Avoid merging into Apache-only files. |
| safeprompt, aimori | GPLv3 and AGPLv3 respectively. Avoid incorporation into the proposed Apache-only product. Combined distribution may require copyleft terms and corresponding source. Modified AGPL network service use also requires assessing remote users' source offer. Do not infer later-version permission. |
| asqav-browser-extension | Elastic License 2.0 (LICENSE:1–3). Restrictions include managed service, license key and notice conditions. Exclude from open-source dependency and copying plans. |
| extension-auditor | No tracked license/notice filename found. No reuse grant established. Require explicit permission before copying. |

Apply these conditions to every matrix row. No source was imported. Before adoption pin revision and artifact digest, verify file headers, nested licenses, generated code, fonts, browser binaries, test redistribution and transitive lockfile graph. Record source, modifications, notices and reviewer in a provenance ledger, generate SBOM and block unresolved items. Only independently authored behavior tests are proposed for restricted projects.
