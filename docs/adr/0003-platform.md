# 0003 · Self-hosted aggregate platform

Proposed for 200–500 endpoints. Prefer a small Fastify TypeScript API with separate ingestion and management processes, REST/OpenAPI, PostgreSQL transactions and Compose. NestJS adds useful module conventions if integrations grow. SQLite simplifies a lab but complicates concurrent writers and separate database roles. Defer Redis and Kubernetes until measurements justify them.

Use a static React console with local CSS and accessible tables. Next.js server rendering and Tailwind/shadcn are optional if UI complexity later warrants them. Avoid a second server runtime now. Compare GitHub Actions with an offline self-hosted pipeline using the same pinned build inputs. Require SHA-256 checkout and attestation tests before choosing a runner. No hosted dependency for product operation.
