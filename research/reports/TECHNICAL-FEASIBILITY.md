# Technical feasibility

Static evidence uses the inventory revisions. These are hypotheses for synthetic tests only.

| Question | Evidence and proposal | Limit |
|---|---|---|
| What counts as a visit? | AI-Safety-Guard plugin/src/platforms.js:39–50 maps hosts. Match full scheme, host and port against the packaged registry. Count one eligible visible top document per lifetime. | Reloads count again. No path, title, tab enumeration or user inference. |
| Can interactions be counted? | AI-Safety-Guard plugin/src/content.js:75–77 shows submit and click hooks. Use a single trusted signal per adapter, prefer submit. Check structural element identity only. | A click may be canceled. Keyboard-only custom widgets may be invisible. Never infer a response or count keystrokes. |
| Can files be observed? | AI-Guardrails src/content/file-upload-interceptor.ts:124–126 and offsend src/core/adapters/shared/file-attach.ts:79–91 expose event points. Observe trusted change or drop inside an approved zone. Immediately bucket type and size, discard object references. | Declared MIME can be empty or false. Ignore directories, paste, synthetic redispatch and inaccessible frames. Bound list processing and report truncation as a coverage limitation. |
| Can transfer be proven? | Offsend rewrites inputs at lines 85–91. That mechanism is excluded. Require a validated file-specific submission signal for attempted and a distinct service acknowledgment for confirmed. | No eligible acknowledgment verified. Auto-upload, retries, removal and generic success UI are ambiguous. Keep selection only and display outcome unknown. |
| Can permissions be audited? | permission-analyzer content.js:4–13 queries state. MDN permissions/page.js:1–14 concerns the extension itself. Test which principal each browser actually reports. | Prompt, exceptions, policy ambiguity or unclear principal yield unknown. No active request. A change to denied does not establish revocation or a user decision. |

For a future read-only Entra ID or Google Workspace connector, scope to approved AI application IDs and grant categories. Separate tenant admin consent, delegated grants and application roles. Normalize provider evidence on the server. Require explicit provider audit records for requested or revoked, never infer from a missing snapshot. Discard subjects and raw tokens from reporting. Verify available scopes and audit access before design approval.

Use delegated listeners so replacement nodes need no DOM scan. Invalidate once per document, test history navigation and back-forward cache without reading routes. Isolated execution still shares DOM. Reject page-world patching, closed-shadow traversal and network inspection. Chromium first on Windows, Linux and macOS. Test Firefox packaging and worker differences separately. Safari, native apps, unmanaged profiles, unknown origins and unsupported layouts remain outside coverage. Missing data cannot establish non-use.
