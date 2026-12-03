from __future__ import annotations

import argparse
import base64
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "abe_helper.rs"
DLL = ROOT / "abe_helper.dll"
BLOB = ROOT / "abe_blob.py"
MIN_DLL_SIZE = 8 * 1024


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def embedded_bytes() -> bytes | None:
    try:
        namespace: dict = {}
        exec(BLOB.read_text(encoding="utf-8"), namespace)
        return base64.b64decode(namespace["DLL_B64"], validate=False)
    except (OSError, KeyError, ValueError):
        return None


def check() -> int:
    if not DLL.is_file():
        print(f"[!] missing {DLL.name}")
        return 1
    embedded = embedded_bytes()
    if not embedded:
        print(f"[!] missing or invalid {BLOB.name}")
        return 1
    on_disk = DLL.read_bytes()
    print(f"dll:      {len(on_disk)} bytes  sha256={sha256(on_disk)}")
    print(f"embedded: {len(embedded)} bytes  sha256={sha256(embedded)}")
    if on_disk != embedded:
        print("[!] mismatch: rebuild with `python build_helper.py`")
        return 1
    print("[+] embedded blob matches abe_helper.dll")
    return 0


def build() -> int:
    if sys.platform != "win32":
        print("[!] abe_helper builds on Windows only")
        return 1
    if not shutil.which("rustc"):
        print("[!] rustc not found on PATH")
        return 1
    if not SRC.is_file():
        print(f"[!] missing {SRC.name}")
        return 1

    cmd = [
        "rustc",
        "--crate-type", "cdylib",
        "--edition", "2021",
        "-C", "opt-level=z",
        "-C", "linker-flavor=lld-link",
        "-C", "linker=rust-lld",
        str(SRC),
        "-o", str(DLL),
    ]
    print(f"[*] {' '.join(cmd)}")
    subprocess.run(cmd, check=True, cwd=ROOT)

    raw = DLL.read_bytes()
    if len(raw) < MIN_DLL_SIZE:
        print(f"[!] suspiciously small DLL ({len(raw)} bytes)")
        return 1

    if BLOB.exists():
        backup = BLOB.with_suffix(".py.bak")
        shutil.copy2(BLOB, backup)

    encoded = base64.b64encode(raw).decode("ascii")
    BLOB.write_text(
        f"DLL_B64 = {encoded!r}\n",
        encoding="utf-8",
    )
    print(f"[+] {DLL.name} ({len(raw)} bytes) -> {BLOB.name}")
    print(f"    sha256={sha256(raw)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Embed abe_helper.dll into abe_blob.py")
    parser.add_argument("--check", action="store_true", help="verify existing blob")
    args = parser.parse_args()
    return check() if args.check else build()


if __name__ == "__main__":
    raise SystemExit(main())
