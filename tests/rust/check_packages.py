# SPDX-License-Identifier: GPL-2.0-or-later
"""Package and build both Rust crates without reaching a registry."""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def unpack(package, archives, destination):
    stem = f'{package["name"]}-{package["version"]}'
    archive = archives / f"{stem}.crate"
    with tarfile.open(archive) as tar:
        tar.extractall(destination, filter="data")
    return archive, destination / stem


def use_packed_sys(lock, sys_package, sys_archive):
    text = lock.read_text()
    packages = text.split("\n[[package]]\n")
    name, version = sys_package["name"], sys_package["version"]
    checksum = hashlib.sha256(sys_archive.read_bytes()).hexdigest()
    for index, section in enumerate(packages[1:], 1):
        package = tomllib.loads(section)
        if package.get("name") == name and package.get("version") == version:
            if package.get("checksum") != checksum or not package.get("source", "").startswith("registry+"):
                raise SystemExit(f"{lock}: wrong registry source or checksum for {name} {version}")
            # Cargo builds the sys crate from the sibling tarball. Keep every
            # registry dependency and version pinned by the packaged lockfile.
            packages[index] = re.sub(r'^(source|checksum) = .*\n', "", section, flags=re.MULTILINE)
            lock.write_text("\n[[package]]\n".join(packages))
            return
    raise SystemExit(f"{lock}: missing {name} {version}")


def main():
    sys_package = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]
    safe_package = tomllib.loads((ROOT / "bindings/rust/safe/Cargo.toml").read_text())["package"]
    with TemporaryDirectory(prefix="tc-rust-packages-") as directory:
        scratch = Path(directory)
        target = scratch / "target"
        env = {**os.environ, "CARGO_TARGET_DIR": str(target)}
        # Cargo's workspace verifier can fail to resolve the other unpublished
        # crate in its temporary registry. Build the two extracted tarballs
        # directly so the check still exercises the distribution files.
        subprocess.run(
            ["cargo", "package", "--locked", "--offline", "--workspace", "--all-features", "--no-verify"],
            check=True, cwd=ROOT, env=env,
        )
        sys_archive, sys_source = unpack(sys_package, target / "package", scratch)
        _, safe_source = unpack(safe_package, target / "package", scratch)
        use_packed_sys(safe_source / "Cargo.lock", sys_package, sys_archive)
        subprocess.run(
            ["cargo", "build", "--locked", "--offline", "--all-features", "--config",
             f'patch.crates-io.{sys_package["name"]}.path="../{sys_source.name}"'],
            check=True, cwd=safe_source, env=env,
        )


if __name__ == "__main__":
    main()
