# SPDX-License-Identifier: GPL-2.0-or-later
"""Package and build both Rust crates without reaching a registry."""

import os
from pathlib import Path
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


def require_patched_sys(lock, sys_package):
    text = lock.read_text()
    packages = text.split("\n[[package]]\n")
    name, version = sys_package["name"], sys_package["version"]
    for section in packages[1:]:
        package = tomllib.loads(section)
        if package.get("name") == name and package.get("version") == version:
            if package.get("source") is not None or package.get("checksum") is not None:
                raise SystemExit(f"{lock}: {name} {version} did not use the local package source")
            return
    raise SystemExit(f"{lock}: missing {name} {version}")


def main():
    sys_package = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]
    safe_package = tomllib.loads((ROOT / "bindings/rust/safe/Cargo.toml").read_text())["package"]
    with TemporaryDirectory(prefix="tc-rust-packages-") as directory:
        scratch = Path(directory)
        target = scratch / "target"
        env = {**os.environ, "CARGO_TARGET_DIR": str(target)}
        # Package the sys crate first. The safe crate names its future registry
        # dependency, so point that lookup at the matching workspace source
        # until the sys crate has been published.
        subprocess.run(
            ["cargo", "package", "--locked", "--offline", "--package", sys_package["name"],
             "--all-features", "--no-verify"],
            check=True, cwd=ROOT, env=env,
        )
        subprocess.run(
            ["cargo", "package", "--locked", "--offline", "--package", safe_package["name"],
             "--all-features", "--no-verify", "--config",
             f'patch.crates-io.{sys_package["name"]}.path="."'],
            check=True, cwd=ROOT, env=env,
        )
        _, sys_source = unpack(sys_package, target / "package", scratch)
        _, safe_source = unpack(safe_package, target / "package", scratch)
        require_patched_sys(safe_source / "Cargo.lock", sys_package)
        subprocess.run(
            ["cargo", "build", "--locked", "--offline", "--all-features", "--config",
             f'patch.crates-io.{sys_package["name"]}.path="../{sys_source.name}"'],
            check=True, cwd=safe_source, env=env,
        )


if __name__ == "__main__":
    main()
