# SPDX-License-Identifier: GPL-2.0-or-later
"""Run each standalone cipher tutorial with its documented Cargo features."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from lesson import execute

from catalog import TUTORIALS

library = Path(sys.argv[1]).resolve()
binding = library / "bindings/rust/safe"
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "src").mkdir()
    for topic in TUTORIALS:
        page = Path(f"guides/rust/{topic}.md")
        text = page.read_text()
        features, = re.findall(r"^\s*.*--features ([\w,-]+)$", text, re.M)
        programs = re.findall(r"^```rust\n(.*?)^```", text, re.M | re.S)
        if not programs:
            raise ValueError(f"Missing Rust program in {page}")
        (root / "Cargo.toml").write_text(f"""[package]
name = "guide"
version = "0.0.0"
edition = "2021"

[dependencies.tiny-crypto-rust]
path = {json.dumps(str(binding))}
features = {json.dumps(features.split(','))}
""")
        env = os.environ.copy()
        env.pop("TINY_CRYPTO_CONFIG", None)
        configs = re.findall(r"^```toml\n(.*?)^```", text, re.M | re.S)
        if configs:
            config, = configs
            manifest = root / f"{topic}.toml"
            manifest.write_text(config)
            env["TINY_CRYPTO_CONFIG"] = str(manifest)
        for program in programs:
            print(page, features, flush=True)
            (root / "src/main.rs").write_text(program)
            execute(page, ["cargo", "run", "--quiet"], cwd=root, env=env)
