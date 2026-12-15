# Source map and limits

### Project material reviewed

Original project specification and contributors' boundaries, architecture draft AI-Observatory-2.0-Architecture.md, both supplied 0.2.4 archives and hash sidecars, laboratory public-key pin and operator-supplied VM transcripts. The stored source bundle includes project scope, ADR 0007 and 0008, the privacy/threat documentation, Windows and browser sources, deployment, release, aggregation and acceptance material. See BASELINE.md for the evidence and its limits. Conditional status in a lab report is not an approval to deploy. Revisions and change records must be independently verified against the actual repository before implementation.

### Primary technical references

These sources establish platform constraints. The choice of components, numerical caps, proposed thresholds, test budgets and risk acceptance are design decisions.

| Area | Source and application |
| --- | --- |
| Extension permissions | [Chrome content scripts](https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts) explains DOM access and isolated worlds. [Security guidance](https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure) covers message validation, minimum permissions and limiting privileged operations. |
| Extension packaging | [Chrome remote hosted code](https://developer.chrome.com/docs/extensions/develop/migrate/remote-hosted-code) and [MDN Native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging). Native messaging is explicitly excluded by project policy. |
| Windows service identity | [Microsoft LocalService](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account) describes the account's own registry context and privileges. Service identity and actual guest evidence matter. |
| HTTP | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html), especially 204 and 503 semantics. The extra receipt protocol is a proposal, not part of HTTP. |
| Signatures | [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) and [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html) for JWS and algorithm definitions. Require review of protected fields, strict validation and cross-runtime vectors. |
| Native queue | [SQLite pragmas](https://sqlite.org/pragma.html#pragma_synchronous) on synchronous durability and WAL behavior. Platform and storage validation remains necessary. |
| Authoritative storage | [PostgreSQL WAL](https://www.postgresql.org/docs/17/runtime-config-wal.html), [standby and synchronous replication](https://www.postgresql.org/docs/17/warm-standby.html), [privileges](https://www.postgresql.org/docs/17/ddl-priv.html), [INSERT and conflicts](https://www.postgresql.org/docs/17/sql-insert.html), [locking](https://www.postgresql.org/docs/17/sql-select.html). Confirm the deployed major version and actual flush semantics. |
| Broker limitations | [Valkey WAITAOF](https://valkey.io/commands/waitaof/) details persistence acknowledgments and limitations. A successful wait does not by itself establish the database commit invariant. |
| Application access and logging | OWASP [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) and [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) cheat sheets. Deny by default, protect logs and minimize sensitive data. |
| Releases | [The Update Framework security properties](https://theupdateframework.io/docs/security/) and [SLSA provenance](https://slsa.dev/spec/v1.1/provenance). Use at build and authorized installation, never as an update command path on the sensor. |
| Privacy assessment | [GDPR official text](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng), especially Articles 5, 25, 32 and 35 as topics for independent review. Country-specific legal analysis and pilot approval remain external decisions. |

### Interpreting model output

The body validator implements the maximum vocabulary of PROTOCOL.md. A real grant authorizes a smaller subset. No signing keys, external services, production storage, real data or OS-specific code are exercised. Passing offline tests does not establish safety of a production parser, browser, operating system, database, deployment, identity broker or network. A confidentiality assessment must include both what source code can access and what a compromised release could do.

