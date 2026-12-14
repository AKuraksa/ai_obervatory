# Architecture · 0.2 development

```
IT distribution -> signed package + policy + unique expiring eligibility ticket
Installation -> independent registration service :9444 -> signed key grant
Browser v1  -----> TLS /events :9443 -> NestJS -> PostgreSQL daily counters
Windows v2  -----^                       |
Administrator -> TLS :443 -> Next.js -> private management listener :9081
```

Arrows into the sensor describe deployment and enrollment only. Ingestion never supplies executable content, settings, eligibility or updates. HTTPS success is an empty 204. Grant and signature verification happen locally at the receiver. The separate enrollment service requires eligibility and possession of a P-256 key. It returns a signed grant bound to the key digest and scope. No credential is shared across installations. Batch size is an operational choice.

The public and management listeners are different Nest applications within one process. They share database authority. Compose publishes only Nginx ports and uses private container networks with plaintext internal hops. Prefer separate administration networks. A compromised gateway could access both listeners. Do not infer a process isolation guarantee. The authority must run outside that stack. A compromised receiver cannot issue a grant under a separately held signing key.

The browser is event driven. Its in-memory 16-job queue drops new events when full. It retries transport failures twice after 1 and 2 seconds with the same signed body and a 5-second timeout per try. Any HTTP response ends that job. Managed policy changes cancel pending work. Browser restart may lose pending observations. The Windows probe sends serially with an 8-second bound per request. It stops on failure and never blocks another application. Neither stores an event spool.

A row lock serializes changes for a given key. A receipt keyed by sensor digest and UUID distinguishes retries from conflicting data. Receipt insertion, last seen day and increment commit together. Traffic is capped at 60,000 requests per process per minute and 180 per authenticated key. This is a fixed window and not a capacity guarantee. One process, one authority running on a separate host, no load balancer assumed. Multiple replicas require coordinated quotas. PGlite is for single-process tests. Production-shaped deployment uses PostgreSQL 17 and a non-superuser role. The app owns its tables. No data warehouse, remote update endpoint or external analytics.

See [decision](docs/adr/0007-modules.md), [coverage](platform/app/catalog.ts), [threats](THREAT-MODEL.md), [field rules](PRIVACY.md), [operations](platform/README.md).
