# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the safe crate and the standalone host modules in one Rust reference."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

library = Path(sys.argv[1]).resolve()
output = Path("dist/rustdoc").resolve()
with tempfile.TemporaryDirectory() as work:
    target = Path(work)
    subprocess.run(["cargo", "doc", "--manifest-path", library / "Cargo.toml", "--locked",
                    "--target-dir", target, "--all-features", "--no-deps", "-p", "tiny-crypto-rust"],
                   check=True)
    host = target / "tiny_crypto_host.rs"
    host.write_text("//! Standalone host library clients and raw ABI declarations.\n" + "".join(
        f'#[path = "{path}"]\npub mod {path.stem};\n'
        for path in sorted((library / "bindings/rust").glob("*.rs"))))
    subprocess.run(["rustdoc", "--edition=2021", "-D", "rustdoc::broken_intra_doc_links", host, "-o", target / "doc"], check=True)
    shutil.copytree(target / "doc", output)
