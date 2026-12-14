# Security policy

Development build for isolated synthetic testing only. Report vulnerabilities privately through the repository security advisories channel if available. Otherwise request a private contact without posting exploit material. Include affected revision, synthetic reproduction and expected boundary. Do not attach real credentials, keys, messages, profiles or logs.

On suspected compromise disable deployment policy, stop ingestion at the network boundary, preserve minimal evidence, revoke affected handles and replace compromised keys. Replace issuer trust independently if the signing key leaks. Reconcile revocations before restoring traffic. Rotate both role secrets to invalidate console access. No automatic updates or telemetry. See [threat model](THREAT-MODEL.md).
