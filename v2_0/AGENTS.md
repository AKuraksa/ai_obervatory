# AI Observatory 2.0 | Working agreement

Read the owner's current request first. Use v2_0 as the single working tree for all 2.0 development. Update it in place. Do not create sibling milestone directories or change v1_0. Keep builds and tests offline and use only 127.0.0.1. Answer the owner in Czech. Write product code, test names and public documentation in English. Keep the existing design snapshot in docs/design-v2/ read-only. It records proposals and old laboratory evidence. Report conflicts, unsupported assumptions and decisions that need review.

## Authority and scope

- Use this new workspace for the 2.0 prototype. Preserve existing work. No changes to the earlier project, archives, machine policy, production services or Git history. Do not commit, push, publish, deploy, install system services or contact real endpoints. No previous release or live credentials are needed.
- Work autonomously on the requested isolated milestone. Plan briefly, implement, run real tests, correct failures and reproduce the result. Do not report a proposed test as a pass. Separate reference-model, product and guest evidence. A blocked environment does not prevent completing independent work.
- Use only generated test data and throwaway local resources. Never read or transmit real prompts, replies, files, browsing history, clipboard contents, usernames, credentials, machine names or real device activity. No capture, automation or endpoint discovery on the development host or its network. Use only locally available development dependencies.
- Keep product endpoints fixed and local for this milestone. No inbound client port, remote commands, remote settings, scripts, self-update, native messaging, broad browsing permissions, client redirects, TLS bypass, dynamic code or secret distribution through public assets. Absence of authorization stops collection. A monitoring failure must never interfere with a user's work.
- Security, privacy and data integrity outrank coverage and throughput. Do not weaken privacy thresholds, alter tests to hide defects, invent evidence or use a privileged process to work around an access denial. Never retain real secrets, raw payloads or sensitive error text in artifacts, logs or metrics.
- Keep the intended Apache-2.0 licensing and notices under review. Do not assume third-party licensing or change an existing repository's object format. Pin dependencies, include a lockfile, audit build hooks and justify any unsafe or native boundaries. No arbitrary post-install scripts.

## Product direction

Self-hosted. Rust server and synthetic sender, durable local SQLite, transactional PostgreSQL. Independent trust roles. A bounded signed acknowledgment is the only success input from ingestion. A per-installation key is not a person. Keep asset labels isolated from behavioral reports. Only closed group counts may be shown. No operational control through the dashboard. Use local semantic HTML and custom CSS for the narrow demo. No Next.js, Tailwind, third-party CDN or vendor telemetry.

Redis/Valkey, a durable broker, Windows Rust versus C#, desktop evidence, browser adapters, real enrollment, packaged deployment and other integrations require their own milestones. Do not enable them during this one. This isolated prototype does not authorize an organizational pilot.

