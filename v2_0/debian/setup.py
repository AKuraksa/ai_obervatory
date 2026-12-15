#!/usr/bin/python3 -I
"""Provision only a fresh local M04 cluster. No passwords in argv or logs."""
import argparse
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys
import warnings

APP = Path("/var/lib/ao-m04")
DB = Path("/var/lib/ao-m04-db/data")
PG = Path("/usr/lib/postgresql/17/bin")
BINARY = "/usr/lib/ai-observatory/ao-server"


def as_user(user, *args, data=None):
    sp.run(["/usr/sbin/runuser", "-u", user, "--", *args], input=data, check=True,
           cwd=Path("/var/lib") / user, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("--name", help="Optional DNS name, resolved separately by the admin browser")
    for key, port in (("web",443), ("ingest",9443), ("enroll",9444)):
        parser.add_argument("--" + key, type=int, default=port)
    a = parser.parse_args()
    if os.geteuid() or not sys.stdin.isatty():
        sys.exit("Use an interactive root console.")
    if DB.exists() or any((APP / f).exists() for f in ["config.json","trust.json","server.keys"]):
        sys.exit("Existing state. Refusing to overwrite it.")
    addr = a.address
    name = a.name or str(addr)
    ports = [a.web,a.ingest,a.enroll]
    if addr.is_unspecified or addr.is_multicast or str(addr).startswith("0.") or int(addr)==4294967295:
        sys.exit("Choose one assigned IPv4 address.")
    if name != str(addr) and (len(name)>253 or not any(c.isalpha() for c in name) or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in name.split("."))):
        sys.exit("Use lower-case DNS labels.")
    if len(set(ports))<3 or not all(1<=n<=65535 for n in ports):
        sys.exit("Choose three distinct ports.")
    os.umask(0o077)
    warnings.simplefilter("error", getpass.GetPassWarning)
    admin=getpass.getpass("Administrator password (12–128 characters): ")
    if not 12<=len(admin)<=128 or not admin.strip() or admin!=getpass.getpass("Repeat password: "):
        sys.exit("Invalid or mismatched password.")
    salt=secrets.token_bytes(32)
    config=dict(endpoint=dict(ip=str(addr),name=name,web=a.web,ingest=a.ingest,enroll=a.enroll),
                salt=list(salt),digest=list(hashlib.pbkdf2_hmac("sha256",admin.encode(),salt,600000)))
    for role in ["reader","registrar","publisher","verifier"]:
        config[role]=secrets.token_hex(32)
    pw=secrets.token_hex(32)
    # The unprivileged database user owns the temporary file. No credential in argv.
    init = """import tempfile,sys,subprocess
with tempfile.NamedTemporaryFile(dir='.') as f:
    f.write(sys.stdin.buffer.read())
    f.flush()
    subprocess.run([sys.argv[1],'-D',sys.argv[2],'-U','migrator','--encoding=UTF8','--locale=C',
                    '--auth=scram-sha-256','--pwfile='+f.name,'--no-instructions'],check=True)
"""
    as_user("ao-m04-db","/usr/bin/python3","-I","-c",init,PG/"initdb",DB,data=(pw+"\n").encode())
    parameters="""listen_addresses=''
unix_socket_directories='/run/ao-pg'
unix_socket_permissions=0770
port=55404
fsync=on
synchronous_commit=on
full_page_writes=on
password_encryption='scram-sha-256'
log_statement='none'
log_min_error_statement=panic
log_parameter_max_length=0
log_parameter_max_length_on_error=0
track_activities=off
"""
    as_user("ao-m04-db","/usr/bin/tee","-a",DB/"postgresql.conf",data=parameters.encode())
    sp.run(["systemctl","start","ao-postgres.service"],check=True)
    as_user("ao-m04",BINARY,"init",data=json.dumps(dict(config,bootstrap=pw)).encode())
    as_user("ao-m04","/usr/bin/python3","-I","-c",
            "import sys,os;os.umask(0o077);open('config.json','xb').write(sys.stdin.buffer.read())",
            data=json.dumps(config).encode())
    sp.run(["systemctl","enable","--now","ao-postgres.service","ao-server.service"],check=True)
    for filename in ["trust.json","admin-ca.crt"]:
        f=APP/filename
        print(f,hashlib.sha256(f.read_bytes()).hexdigest().upper())
    print("https://"+name+("" if a.web==443 else ":"+str(a.web))+"/")


if __name__=="__main__":
    main()
