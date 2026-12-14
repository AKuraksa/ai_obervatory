# Upstream decisions for 0.2.4

The Phase 0 inventory and license review in research/reports cover the pinned snapshots. Keep the existing Playwright harness (Apache-2.0), registry design informed by AI-Safety-Guard (MIT), adapter separation informed by Offsend (Apache-2.0) and closed validation informed by Umami (MIT). No new code copied or vendor SDK installed. The release SBOM tracks packaged dependencies. Documentation links below describe interfaces only. Recheck the target version, maintenance, licensing, restrictions and cost before adopting software or subscribing to APIs. No commercial service is required for the fixtures.

| Source | Fit and decision |
|---|---|
| [Chrome alarms](https://developer.chrome.com/docs/extensions/reference/api/alarms) and [extension storage](https://developer.chrome.com/docs/extensions/develop/concepts/storage-and-cookies) | Reuse built-in APIs for bounded retry. Suspension, alarm delays and profile deletion prevent a delivery guarantee. |
| [File picker cancellation](https://developer.mozilla.org/en-US/docs/Web/API/HTMLInputElement/cancel_event) | Reselecting the same files can fire cancel. No failed transfer inferred. |
| [Windows process start events](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/krnlprov/win32-processstarttrace) | PID and name alone cannot verify the publisher. Avoid machine-wide tracing and SID collection. |
| [VS Code API](https://code.visualstudio.com/api/references/vscode-api) | isActive is a host signal. No supported host integration with adequate session attribution has been tested. Keep versioned package detection only. |
| [llama.cpp server](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md) | Accept a minimized external projection of llamacpp:tokens_predicted_total. Avoid opening a model API or reading labels. |
| [Pi-hole](https://docs.pi-hole.net/database/query-database/) | Reuse Python SQLite in read-only mode against a local queries view with timestamp and domain. Fail closed on incompatible schema. A DB reader still has sensitive access. |
| [OPNsense](https://docs.opnsense.org/manual/reporting_unbound_dns.html) and [Wazuh](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/integration.html) | Resolver reports and custom alerts can carry unrelated domains and personal data. Require a reviewed positive projection at source. Do not copy alert payloads, query privileged indices or install broad agents. |
| [Workspace token audit](https://developers.google.com/workspace/admin/reports/v1/guides/manage-audit-tokens) and [Graph Copilot usage](https://learn.microsoft.com/en-us/graph/api/reportroot-getmicrosoft365copilotusageuserdetail?view=graph-rest-beta) | Actors, scopes or user-level records and broad reporting access exceed the fixture need. No live tenant grant. Token consent cannot establish usage. |

No additional deployment dependency was justified for the narrow local filters. Their contracts and tests remain project-owned. No conclusion about current provider availability, entitlement or pricing follows from the interface review.
