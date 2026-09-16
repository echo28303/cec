#!/usr/bin/env python3
"""Extract pinned Ubuntu Clang18 driver/headers for the observed libclang18 host.

No package installation, maintainer scripts, privileges, or global configuration.
On other hosts use an available compatible clang/libclang or adjust the reviewed
toolchain record. Download SHA256 values are from the Ubuntu APT package index.
"""
import hashlib
from pathlib import Path
import subprocess
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = {
    "libclang-common-18-dev_18.1.3-1ubuntu1_amd64.deb": "d41631bb752815a8196261d1030c096591c59678c8adfbf2e6a740a691b49e80",
    "clang-18_18.1.3-1ubuntu1_amd64.deb": "628b16701014ef7ad648380b20ea74b90dd543857f933b3e34d2fc042783de25",
}


def main():
    downloads = ROOT / ".local/downloads"
    dest = ROOT / ".local/toolchains/clang18"
    downloads.mkdir(parents=True, exist_ok=True)
    dest.mkdir(parents=True, exist_ok=True)
    for name, expected in PACKAGES.items():
        path = downloads / name
        if not path.exists():
            with urllib.request.urlopen("https://archive.ubuntu.com/ubuntu/pool/universe/l/llvm-toolchain-18/" + name, timeout=60) as r:
                data = r.read(2_000_000)
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("official package checksum mismatch")
            path.write_bytes(data)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("retained package checksum mismatch")
        subprocess.run(["dpkg-deb", "-x", str(path), str(dest)], check=True)
    subprocess.run([str(dest / "usr/bin/clang-18"), "--version"], check=True)


if __name__ == "__main__":
    main()
