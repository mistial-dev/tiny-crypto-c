# SPDX-License-Identifier: GPL-2.0-or-later
"""Run standalone Rust guides with the published Cargo and host settings."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from lesson import ExampleRun

from catalog import TUTORIALS, TUTORIAL_SECTIONS

library = Path(sys.argv[1]).resolve()
binding = library / "bindings/rust/safe"
native = Path(sys.argv[2]).resolve(strict=True)


def run_host(results, page, root, program):
    source = root / "host-check.rs"
    source.write_text(program)
    rlib = root / "libtiny_crypto_host.rlib"
    exe = root / "host-check"
    rustc = ["rustc", "--edition=2021", "-L", f"native={native}"]
    subprocess.run([*rustc, "--crate-type=rlib", "--crate-name", "tiny_crypto_host",
                    library / "bindings/rust/host.rs", "-l", "dylib=tiny-crypto-c-ffi",
                    "-o", rlib], check=True)
    subprocess.run([*rustc, source, "--extern", f"tiny_crypto_host={rlib}", "-o", exe], check=True)
    env = dict(os.environ, LD_LIBRARY_PATH=str(native), DYLD_LIBRARY_PATH=str(native))
    results.execute(page, [exe], program=program, cwd=library, env=env)

results = ExampleRun("rust")
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory) / "trust-check"
    (root / "src").mkdir(parents=True)
    (root.parent / "tiny-crypto-c").symlink_to(library, target_is_directory=True)
    for topic in ("gzip", *TUTORIALS, *TUTORIAL_SECTIONS, "der", "aes-kw", "x509-store", "tlv", "piv-sm", "twic-ccl", "twic", "twic-barcode", "piv-card"):
        page = Path(f"guides/rust/{topic}.md")
        text = page.read_text()
        if topic == "twic-barcode":
            # This section reuses the project set up earlier in the TWIC chapter.
            text = page.with_name("twic.md").read_text().split("```rust", 1)[0] + text
        selections = re.findall(r"^\s*.*--features ([\w,-]+)$", text, re.M)
        if topic in ("x509-extensions", "x509-store", "piv-sm", "piv-card"):
            features = []
        else:
            selection, = selections
            features = selection.split(",")
        programs = re.findall(r"^```rust\n(.*?)^```", text, re.M | re.S)
        if not programs:
            raise ValueError(f"Missing Rust program in {page}")
        (root / "Cargo.toml").write_text(f"""[package]
name = "guide"
version = "0.0.0"
edition = "2021"

[dependencies.tiny-crypto-rust]
path = {json.dumps(str(binding))}
features = {json.dumps(features)}
""")
        env = os.environ.copy()
        env.pop("TINY_CRYPTO_CONFIG", None)
        configs = re.findall(r"^```toml\n(.*?)^```", text, re.M | re.S)
        if topic == "x509-store":
            if len(programs) != 2 or not configs:
                raise ValueError(f"{page} needs both safe and host programs and a manifest")
            safe, host = programs
            run_host(results, page, root, host)
            programs = [safe]
        if configs:
            config, = configs
            manifest = root / f"{topic}.toml"
            manifest.write_text(config)
            env["TINY_CRYPTO_CONFIG"] = str(manifest)
        for program in programs:
            print(page, features, flush=True)
            (root / "src/main.rs").write_text(program)
            results.execute(page, ["cargo", "run", "--quiet"], program=program, cwd=root, env=env)
results.finish()
