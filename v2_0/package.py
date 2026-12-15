"""Make separate handover archives from an explicit allowlist. No credentials or runtime."""
from pathlib import Path
import hashlib
import io
import tarfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
DEB = DIST / "debian"
WIN = DIST / "windows"
DEB.mkdir(parents=True, exist_ok=True)
registry = ROOT / ".cache/registry"
index = "index.crates.io-1949cf8c6b5b557f"
crate_dir = registry / "cache" / index
index_dir = registry / "index" / index
prefix = "ao-server-m04/"
source = DEB / "ao-server-m04-debian13-amd64.tar.gz"
client = WIN / "ao-client-windows-x64.zip"
binary = WIN / "ao-client.exe"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def index_record(name):
    if len(name) < 3:
        return str(len(name)) + "/" + name
    if len(name) == 3:
        return "3/" + name[0] + "/" + name
    return name[:2] + "/" + name[2:4] + "/" + name


def add(path, name, mode=0o644):
    data = path.read_bytes()
    if name.startswith("debian/"):
        data = data.replace(b"\r\n", b"\n")
    entry = tarfile.TarInfo(prefix + name)
    entry.size = len(data)
    entry.mode = mode
    bundle.addfile(entry,io.BytesIO(data))


def offline(path):
    add(path, "offline/registry/" + path.relative_to(registry).as_posix())


with tarfile.open(source, "w:gz", compresslevel=5) as bundle:
    for name in ("Cargo.toml", "Cargo.lock", "LICENSE", "README.md", "THIRD_PARTY_NOTICES.md",
                 "migrations/001.sql", "migrations/004.sql", "windows/README.md",
                 "tests/interop.json", "tests/vectors.json"):
        add(ROOT/name,name)
    for name in ("app.js","client.rs","contract.rs","dashboard.rs","detection.rs","devices.rs","main.rs",
                 "native.rs","protocol.rs","queue.rs","server.rs","station.rs","style.css","transport.rs","web.rs"):
        add(ROOT/"src"/name,"src/"+name)
    for name in ("postinst","prerm","setup.py","build.sh","wait-db","check-replay.sh","control",
                 "ao-server.service","ao-postgres.service","README.md"):
        add(ROOT/"debian"/name,"debian/"+name,0o755 if name in
            ("postinst","prerm","setup.py","build.sh","wait-db","check-replay.sh") else 0o644)
    offline(index_dir/"config.json")
    records=set()
    count=0
    for p in tomllib.loads((ROOT/"Cargo.lock").read_text())["package"]:
        if "checksum" not in p:
            continue
        name=p["name"]
        if name not in records:
            offline(index_dir/".cache"/index_record(name))
            records.add(name)
        archive=crate_dir/(name+"-"+p["version"]+".crate")
        if archive.is_file():
            if sha(archive) != p["checksum"]:
                raise RuntimeError("Invalid archive " + archive.name)
            offline(archive)
            count+=1
print("Verified archives from Cargo.lock", count)
with tarfile.open(source,"r:gz") as packed:
    for entry in packed:
        assert entry.isfile() and entry.name.startswith(prefix)
        assert len(packed.extractfile(entry).read())==entry.size
with zipfile.ZipFile(client,"w",compression=zipfile.ZIP_DEFLATED) as z:
    z.write(binary,binary.name)
    z.write(ROOT/"windows/README.md","README.md")
    z.write(ROOT/"THIRD_PARTY_NOTICES.md","THIRD_PARTY_NOTICES.md")
    z.write(ROOT/"LICENSE","LICENSE")
with zipfile.ZipFile(client) as z:
    assert z.testzip() is None
    assert z.read(binary.name)==binary.read_bytes()
manifest = "".join(sha(path)+"  "+path.relative_to(DIST).as_posix()+"\n" for path in (source,client,binary,DIST/"POSTUP.md"))
(DIST/"SHA256SUMS").write_text(manifest,encoding="ascii",newline="\n")
print(manifest)
