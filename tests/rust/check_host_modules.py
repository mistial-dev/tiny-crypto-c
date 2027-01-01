# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile the module set each Rust host file documents for copying clients.

Every file beside ffi.rs carries a "Host modules:" paragraph naming the other
files it needs. Each set is compiled as a nested module, so it also has to
resolve without being the crate root. The host crate's examples are compiled
against the whole client. No native library is linked.
"""

from pathlib import Path
import re
import subprocess
import tempfile

HOST = Path(__file__).resolve().parents[2] / "bindings/rust"


def documented(module):
    """Return the modules named in the header of one host file."""
    header = " ".join(line[3:].strip() for line in (HOST / f"{module}.rs").read_text().splitlines()
                      if line.startswith("//!"))
    match = re.search(r"Host modules: ((?:`\w+`(?:, )?)+)\.", header)
    if not match:
        raise SystemExit(f"{module}.rs: missing the Host modules paragraph")
    return re.findall(r"`(\w+)`", match.group(1))


def examples(directory):
    """Type-check every example against the host client."""
    client = Path(directory) / "libtiny_crypto_host.rmeta"
    rustc = ["rustc", "--edition=2021", "-D", "warnings", "--emit=metadata", "--out-dir", directory]
    builds = [(HOST / "host.rs", ["--crate-type=rlib", "--crate-name=tiny_crypto_host"])]
    builds += [(path, ["--crate-type=bin", "--extern", f"tiny_crypto_host={client}"])
               for path in sorted((HOST / "host/examples").glob("*.rs"))]
    for source, options in builds:
        result = subprocess.run([*rustc, *options, str(source)], capture_output=True, text=True)
        if result.returncode:
            return [f"{source.name}: does not compile\n{result.stderr}"]
    return []


def main():
    modules = re.findall(r"(?m)^pub mod (\w+);", (HOST / "host.rs").read_text())
    failures = []
    with tempfile.TemporaryDirectory(prefix="tc-host-modules-") as directory:
        root = Path(directory) / "client.rs"
        for module in modules:
            if module == "ffi":
                continue
            names = sorted({module, *documented(module)})
            root.write_text("pub mod client {\n" + "".join(
                f'    #[path = "{(HOST / f"{name}.rs").as_posix()}"]\n    pub mod {name};\n'
                for name in names) + "}\n")
            # A subset leaves some shared helpers unused.
            result = subprocess.run(
                ["rustc", "--edition=2021", "--crate-type=rlib", "--emit=metadata",
                 "-D", "warnings", "-A", "unused", "--out-dir", directory, str(root)],
                capture_output=True, text=True)
            if result.returncode:
                failures.append(f"{module}.rs: documented set does not compile\n{result.stderr}")
        failures += examples(directory)
    if failures:
        raise SystemExit("\n".join(failures))
    print("Documented Rust host module sets and examples compile")


if __name__ == "__main__":
    main()
