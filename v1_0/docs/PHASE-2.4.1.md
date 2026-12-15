# Phase 2.4.1 | Windows and Chromium reliability | 0.2.5

## Decision and scope

Conditional GO for independent isolated acceptance. NO-GO for a pilot and production. This is a signed lab candidate. The supplied VMware results apply to 0.2.4 only. No real application installation, machine policy, certificate store, service or VM was modified here. The exact guest stop failure, genuine detection, optional session path and browser distribution remain unaccepted. No adaptive production reporting or performance tuning. The prior PGlite regression remains open.

Read [Windows architecture and catalog](WINDOWS-2.4.1.md), [browser adapters](BROWSER-2.4.1.md), [privacy](PRIVACY-2.4.1.md), [deployment, upgrade and retirement](../platform/DEPLOYMENT.md) and [guest procedure](PHASE-2.4-ACCEPTANCE.md). These supersede earlier candidate instructions. The receiver accepts prior scopes, identifiers, grants and receipts without a new migration. The additive picker state requires the new receiver before browser upgrade.

## Defect ledger

Paths are relative to platform unless prefixed with ../. The brief grouped WIN-002 through WIN-012 and several BRW IDs. Their individual topics below are working labels for traceability. T numbers refer to the acceptance gates below. Synthetic means local fixture evidence only. Pending means implemented with an independent gate outstanding.

| ID | Root cause or observed gap | Files and correction | Evidence, limit and disposition |
|---|---|---|---|
| WIN-001 | Synchronous cancellation in callback, late STOP_PENDING, unchecked SCM errors, indefinite wait | windows/Service.cs, ../deployment/lab/accept-client.ps1. HandlerEx, serialized status, async cancellation, timed checkpoints, failure codes | Build and static checks. T1 pending. No original HRESULT, guest cause unconfirmed |
| WIN-002 | Coupled probe swallowed failures | windows/Providers.cs. Isolated provider results and local status vocabulary | Self-test denial and failure. T12 synthetic |
| WIN-003 | Process name equated to product | windows/Evidence.cs, Providers.cs. Release catalog, path checks, signed Cursor rule | T2–4 synthetic. Genuine file pending |
| WIN-004 | Cursor alias and product variation | Providers.cs. Anysphere, original filename, Cursor or Grok Build, signer, uninstall normalization | T2 synthetic. Real chain and publisher metadata pending |
| WIN-005 | No current-user MSIX query | Providers.cs. Exact family registration and process lookup | T5 path fixtures only. Package attribution pending |
| WIN-006 | Versioned runtime confusion | Providers.cs. Primary family only, narrow path fallback | T5 synthetic runtime rejected |
| WIN-007 | Missing Ollama GUI alias and layout | Evidence.cs, Providers.cs. Both executable names and shared product ID | T6 synthetic. Metadata-free binary requires pin. No inference |
| WIN-008 | Service profile is not interactive | Sessions.cs, Program.cs, Providers.cs. Explicit standard-user mode with fixed pipe projection | T9 synthetic serialization only. IPC ACL and timing pending |
| WIN-009 | Missing Copilot Chat and built-in roots | Evidence.cs, Providers.cs. Shared ID, validated manifests and approved roots | T7 synthetic. Activation unsupported |
| WIN-010 | Machine-only npm path | Providers.cs. Local Programs and roaming npm roots | T8 synthetic. Generic runtime execution unsupported |
| WIN-011 | Potential duplicate sessions or processes | Sessions.cs, Providers.cs. Bitmap union and signal set | T10 synthetic. Concurrent sessions pending |
| WIN-012 | Optional missing folders counted as failures | Providers.cs. Missing file and directory distinguished from access denial | T11 synthetic. Real ACL pending |
| WIN-013 | Generic Unknown transport result | Program.cs, Service.cs. Backoff, HTTP, socket, timeout and transport categories | T13 synthetic TLS success. Real failures pending |
| WIN-014 | No bounded fast recovery option | Evidence.cs, Service.cs. Lab marker, ten-second interval, explicit cap | T13 self-test ceiling. Guest timing pending |
| WIN-015 | Oldest eviction invisible | Evidence.cs, Service.cs. Overflow, pending, attempt, next retry and acknowledgements | T13 synthetic 244 evictions. Guest logs pending |
| WIN-016 | Invalid bytes silently reset | Evidence.cs. Distinguish invalid items, expiry and unrecoverable queue | T13 synthetic. Malformed whole-buffer count indeterminate |
| BRW-001 | Public templates unusable as installs | ops/browser.cjs. Explicit scope and readiness file | T18 synthetic. Requires approved signing channel |
| BRW-002 | Manual policy construction | ops/browser-policy.cjs. Validate separate private mapping and disabled initial state | T18 synthetic. No live GPO |
| BRW-003 | Lab and enterprise confusion | ops/lab-browser.cjs, package-sensor.cjs, browser/status.js. Stable key and private slots | T17–18 synthetic. No forced unpacked install |
| BRW-004 | Every send reread stale files | browser/observe.js, contract23.js. Consume a projected batch once, replacement state | T14 synthetic. No network outcome |
| BRW-005 | Enclosing form mandatory | browser/adapters.js. Provider-specific container alternatives | T15 synthetic. Live site variants pending |
| BRW-006 | Outside-form drops ignored | browser/observe.js. Scoped drop handling | T14 synthetic. Unrelated zones ignored |
| BRW-007 | SPA reuse and layout drift | browser/observe.js. Reset associations, report unknown | T15 synthetic. Silent site changes may be missed |
| BRW-008 | Silent 16-item cap | browser/observe.js, diagnostics.js. Capped overflow buckets | T14 synthetic. No exact count beyond cap |
| BRW-009 | Hidden failures | browser/diagnostics.js, status.js, transport.js. Bounded worker diagnostics | T14 fixtures. Counters reset on worker restart |
| BRW-010 | Build rewrote JavaScript strings | package-sensor.cjs, ops/browser-rules.cjs, browser/. Copy named source modules | Packaged source comparison passed |
| BRW-011 | Restart confused with attachment recount | test/mv3.cjs. One outstanding click, restart, duplicate replay, drain | T16 Chromium passed with Node TLS substitution. Real browser TLS pending |
| BRW-012 | Policy configured but not applied | browser/identity.js, register.js, outbox.js, windows/Diagnose.ps1. Mode validation, abort and local withdrawal | T17–18 synthetic. Browser restart may be needed |
| DEP-007 | Detached signature cannot satisfy execution policy | DEPLOYMENT.md. Approved signing and verification workflow | T20 pending. Blocked under restrictive policy until approved signing |
| DOC-001 | Stale phase names and artifact names | DEPLOYMENT.md, README.md, docs, ops and catalog version alignment | Release checks and independent guest procedure. Historical files retained |

## Local evidence

Windows x64, approved offline .NET 8.0.33 and WiX inputs, Node 24, PGlite, synthetic data. Build and self-contained publish succeeded. No package installation from a network feed. Self-test on the published executable recorded 72 ms wall, 78.125 ms process CPU, 33,095,680 bytes RSS and 42,572 serialized bytes for the capped queue exercise. This covers the fixture, serialization and recovery only. Real provider duration, IPC overhead, steady-state CPU, memory and disk remain NOT TESTED. Collect separate service and helper measurements on guests.

From the development root run node tests/security.cjs, node tests/validation.cjs, node tests/coverage-research.cjs and node tests/browser.cjs with approved Playwright and OpenSSL. Security checks passed, 29 validation and 2 evidence tests passed, historical Chromium fixture intercepted 40 requests. From platform build the endpoint in Release and run Endpoint.exe --self-test. Run npm run build with reviewed locked modules. Set ENDPOINT_TEST=1 and CONSOLE_TEST=1, then node --test test/*.test.cjs. All 17 passed including the real synthetic .NET HTTPS path and eleven console sections. Run node demo.cjs --check and node test/mv3.cjs. Both passed. Eleven events accepted, one pending UUID recovered, second delivery did not double count. Browser fetch was captured. Node performed TLS. No live site claim.

## Independent acceptance supplement

Use the verified full archive and guest guide. T1–T20 are **NOT TESTED on 0.2.5 guests**. Use only disposable guest accounts and synthetic data. Genuine software requires separate operator approval, independent provenance and license review. No automatic third-party installs. Collect counts only, never raw inventory. For positive deltas on a single isolated synthetic lab, compare grouped daily counts locally in the guest database before and after each forced cycle. Never change portal suppression. Record product, signal kind, status and counts without identifiers. If evidence is unavailable record BLOCKED. Stop on any unexpected collection.

1. **T1** Run deployment/lab/accept-client.ps1 -RestartTest in elevated x64 PowerShell. Require ten zero-exit stops within twelve seconds each, running after each start, same key, events 100/103. Repeat with gateway offline. Preserve SCM error category on failure.
2. **T2** With the authorized helper running, compare closed and running genuine Cursor. Require installation and running deltas separately. Check supplied Anysphere / Grok Build variant and a current reviewed version.
3. **T3** Use PHASE-2.2.md's disposable renamed ping fixture with genuine Cursor closed. No running sample.
4. **T4** Test an unsigned metadata lookalike and a mismatched publisher pin. No Cursor running sample. Restore the approved pin independently.
5. **T5** Compare genuine primary MSIX closed, running and runtime-only cases. Require one installation per cycle and no extra runtime product. Verify actual package mapping locally.
6. **T6** Test approved Ollama GUI, runtime and both. Require at most one running signal per cycle and no inference.
7. **T7** Compare approved Copilot Chat alone and alongside legacy Copilot in the current profile, built-in layout and managed location. Require one extension signal.
8. **T8** Repeat guest guide step 14 in both approved npm roots. Require correct manifest only.
9. **T9** Test UserEvidence absent, then explicitly enabled in one standard session. Another unassigned profile must not be read. Test malformed frames and a network logon in isolated conditions. No signal or response. No key in helper.
10. **T10** Launch two authorized sessions with matching products. Require one combined positive per kind per machine cycle. Stop one session and check expiry.
11. **T11** Leave optional folders absent. Check NotInstalled locally, with no error attributed to those folders.
12. **T12** Supply malformed fixture metadata beside a valid independent provider. Confirm the valid signal and bounded failure category. Do not change profile ACLs.
13. **T13** Follow the queue procedure below and record cycle CPUms, RSS, ms, queue bytes and helper measurements over ten cycles. Test the optional retry ceiling, expiry and corruption separately with synthetic data only.
14. **T14** Select A, replace with B, clear, select C, send twice, select C again and send. Expect two inferred file attempts. Repeat with a drop, reset, cancellation and 19 files. Require no invented outcome and an overflow diagnostic.
15. **T15** Repeat with a scoped non-form composer. Replace the editor, navigate within the page and use an unknown layout. No stale attachment attempt. Unknown coverage must be visible.
16. **T16** Interrupt gateway, click once, restart browser with the same profile, reconnect, wait through backoff, check one increment and empty outbox. Repeat independently for Chrome and Edge.
17. **T17** Deactivate locally and reopen the fixture. No new events after settling. Test Windows Enabled=0 independently.
18. **T18** Apply disabled management policy while online and offline. Check policy UI and popup after reload or restart. No additional events once applied. Test missing and invalid policy. Require distinct identities per browser.
19. **T19** Upgrade from 0.2.4 per DEPLOYMENT.md. Compare authority, database, revocations, handles, grants and pending IDs. Never renew a grant just to pass the test.
20. **T20** Repeat clean installation on Debian 13 with 2 vCPU and 2 GB and on Windows 11. Verify catalog, hostnames, enrollment, boot and retirement including user assignment removal.

### T13 reconciliation

In an isolated fresh lab stop the gateway only. On the marked Windows guest use deployment/lab/queue-check.ps1 -Mode Capture -PrivateFile D:\Protected\pending.txt -SyntheticOnly after a backlog forms. Use a new protected file. It contains hashes of random event UUIDs only. Reboot before expiry or overflow, repeat with -Mode Preserved while offline. Restore the gateway and run -Mode Drained after acknowledgements. Transfer only the private comparison file to the protected Debian guest and run bash deployment/lab/queue-check.sh --synthetic-only /secure/pending.txt as root. Require exactly one receipt for each item on the original lab identity and conserved totals. Dispose of both comparison copies. Do not use this diagnostic on operational data.
