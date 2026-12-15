# Contributor boundaries

Read docs/PROJECT-SPECIFICATION.md, docs/PHASE-2.md and ADR 0007 first. Keep public text and code in English. Use synthetic data only. Preserve the SHA-256 Git repository and Apache-2.0 license. Do not commit, push or deploy without explicit approval.

Never ingest prompts, content, user identifiers, command lines, paths or unrelated activity. Do not add a control channel, TLS exceptions or privileged persistence. Keep issuer and ingestion separate. Review provenance, license, integrity and lifecycle scripts before dependency installation. Use npm ci --ignore-scripts. Keep secrets outside archives. Run the tests in platform/README.md and identify each substitute and blocked guest test.
