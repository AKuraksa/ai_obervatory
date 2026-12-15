"""Development only. No Python, database or toolchain is distributed with the client."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile

ROOT=Path(__file__).resolve().parent
LAB=ROOT/".lab"
WINDOWS=os.name=="nt"
def build():
    env = os.environ.copy()
    target = ROOT / "target"
    if WINDOWS:
        cache_id = (LAB / "compiler-id").read_text().strip()
        if not re.fullmatch("[0-9a-f]{16,32}", cache_id):
            raise SystemExit("Neplatné označení lokálního překladače.")
        temp = Path(tempfile.gettempdir())
        gcc = temp / ("ao-m01-" + cache_id) / "mingw64/bin"
        if not (gcc / "gcc.exe").is_file():
            gcc = temp / ("ao-m03-" + cache_id) / "mingw64/bin"
        if not (gcc / "gcc.exe").is_file():
            archive = LAB / "gcc.zip"
            with archive.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if digest != "3c69305081e4a647144339a936244fcf7d3d9e558319e1ad7be2cd2886d4b6a1":
                raise SystemExit("Neplatný lokální archiv MinGW.")
            gcc.parents[1].mkdir(exist_ok=True)
            sp.run([Path(os.environ["SystemRoot"]) / "System32/tar.exe", "-xf", archive,
                    "-C", gcc.parents[1]], check=True)
        bins = [LAB / "rust/bin", gcc]
        for folder, name in zip(bins, ["cargo.exe", "gcc.exe"]):
            if not (folder / name).is_file():
                raise SystemExit(f"Chybí {folder / name}")
        target = temp / ("ao-m03-" + cache_id) / "out"
        env["PATH"] = os.pathsep.join(map(str, bins + [env["PATH"]]))
        env["CARGO_HOME"] = str(ROOT / ".cache")
        # Keep local paths out of Rust diagnostics and native linker symbols.
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([
            f"--remap-path-prefix={ROOT}=/source",
            f"--remap-path-prefix={temp}=/build",
            "-Cstrip=symbols",
        ])
    env.update(CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE="true")
    cargo = LAB / "rust/bin/cargo.exe" if WINDOWS else "cargo"

    mode=sys.argv[1]
    if mode not in ("build","test"):
        sys.exit("build or test")
    sp.run([cargo,mode,"--offline","--locked","--release","--bin","ao-client"],cwd=ROOT,env=env,check=True)
    if mode=="build":
        dest=ROOT/"dist/windows"
        dest.mkdir(parents=True,exist_ok=True)
        shutil.copy2(target/"release/ao-client.exe",dest/"ao-client.exe")

if __name__=="__main__":
    build()
