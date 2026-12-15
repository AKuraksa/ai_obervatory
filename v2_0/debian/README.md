# AI Observatory server · Debian 13 amd64

Use two isolated laboratory machines with synchronized UTC clocks. For the prebuilt DEB, verify its SHA-256 and skip to section 2. Use the private laboratory address assigned to Debian. The example below uses 192.0.2.10 as a documentation placeholder. Never bind a wildcard.

## 1. Build on a prepared Debian 13 amd64 host

Use an unprivileged user, a preinstalled native Rust and Cargo 1.94.0 toolchain, build-essential, dpkg, bash, tar and coreutils. For the isolated replay check, install PostgreSQL 17 tools locally first. Prepare all OS packages from your approved offline media. Use a toolchain already present on disk.

The M04 Debian archive includes 98 crate files verified against Cargo.lock, including `libc-0.2.191.crate`, and the corresponding public registry index records. This cache targets the Debian server. Other platforms may need additional crates. Start in the directory containing the archive.

```sh
tar -xzf AI-Observatory-M04-Debian13-amd64.tar.gz
cd ao-m04-debian13
sha256sum --check SHA256SUMS
cd ao-server-m04
bash debian/build.sh
bash debian/check-replay.sh
```

The check runs in a fresh temporary PostgreSQL 17 instance, without a TCP listener. It calls the transactional ingestion function twice with identical synthetic input, verifies two separate totals remain one each, checks reader privileges and closes the day. Do not run it as root. The installable artifact is ai-observatory-server_2.0.0~m04-1_amd64.deb. Transfer that file to the Debian VM if the build was on a different host.

## 2. Install on the Debian VM

The package requires systemd, postgresql-17, postgresql-client-17, python3, adduser, util-linux, libc6 and libgcc-s1. Have these available locally before installation. The setup creates its own cluster and service accounts. It never attaches to a distribution cluster. On a clean host avoid creating a separate default cluster when provisioning the PostgreSQL packages.

```sh
sudo apt install --no-install-recommends ./ai-observatory-server_2.0.0~m04-1_amd64.deb
# Replace the example with the approved static IPv4 address before running.
sudo ao-setup 192.0.2.10
sudo systemctl status ao-postgres.service ao-server.service --no-pager
sudo sha256sum /var/lib/ao-m04/trust.json /var/lib/ao-m04/admin-ca.crt
sudo install -m 0644 /var/lib/ao-m04/trust.json ./trust.json
sudo install -m 0644 /var/lib/ao-m04/admin-ca.crt ./admin-ca.crt
```

Run setup once from an interactive console. Enter the administrator password twice (12–128 characters). The optional flags are `--name ao.example.test --web 443 --ingest 9443 --enroll 9444`. When specifying a name, make sure the administrator browser resolves it to that IP and uses the name exactly. Without a name, the certificate SAN and browser authority use the literal IP. The native client always dials the pinned IP and checks the configured certificate identity. The endpoint is fixed at provisioning. Changing it requires deliberate reprovisioning. Keep the protected configuration and database together when backing up.

Only 443 (administration), 9443 (reports and receipt probe) and 9444 (registration) are used on the approved address by default. PostgreSQL uses /run/ao-pg/.s.PGSQL.55404 with SCRAM and no TCP listener. Both services start on boot. No firewall rules are installed.

## 3. Enroll and verify

Export only the two public files. Compare both SHA-256 digests with the Debian console over an independent channel. Trust admin-ca.crt in the dedicated laboratory administrator browser profile only after verifying it. The client uses its own pinned CA and needs only trust.json. Never bypass a certificate warning.

1. Open the HTTPS address printed by setup and log in. Select **Zařízení → Vytvořit jednorázový kód**. Hand the code privately to the operator. Do not pass it on a command line.
2. Follow the [Windows steps](../windows/README.md). Refresh the inventory, compare the complete fingerprint, set LAB-PC-017, check both approvals and submit. The request expires after 15 minutes. The signed permission is valid for 365 UTC days. This version has no automatic renewal.
3. Verify with command **4**, then request a real local preview with **1**. Confirm with **2** only if a positive is present. No positive means there is no batch. Wait for the signed receipt.
4. On Debian run `sudo systemctl stop ao-server.service`. Leave PostgreSQL and the Windows client running. Take a new snapshot and confirm it. Check the client indicates that it is waiting. Run `sudo systemctl start ao-server.service`. Wait for automatic delivery and an empty queue. A client restart should keep its fingerprint and pending batch.
5. Sign in again. **Aplikace Windows** will remain empty with one station. Publication requires five distinct keys per daily group and D+9 closure.

To stop both services use `sudo systemctl stop ao-server.service ao-postgres.service`. Start them again with `sudo systemctl start ao-postgres.service ao-server.service`.

The supplied server build report describes a separate SQL check in PostgreSQL single-user mode. The packaged services, socket permissions, real application metadata and two-machine trial still require verification on the target machines. The packages are unsigned.
