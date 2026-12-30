# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Regenerate the checked-in vectors in a scratch tree and compare.

`make regenerate-vectors` runs these generators. They need the Python
cryptography and pycryptodome packages and an openssl command.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Generator name and the files it writes.
GENERATORS = {
    "hash": ("tests/hash/test_vectors.h",),
    "des": ("tests/des/test_vectors.h",),
    "des_edge": ("tests/des/edge_vectors.h", "tests/vectors/des/edge_cases.json"),
    "kdf": ("tests/kdf/test_vectors.h",),
}


class GeneratedVectorTests(unittest.TestCase):
    def test_regeneration_matches_the_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            shutil.copytree(ROOT / "tools", scratch / "tools",
                            ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(ROOT / "tests/vectors/kdf", scratch / "tests/vectors/kdf")
            for outputs in GENERATORS.values():
                for output in outputs:
                    (scratch / output).parent.mkdir(parents=True, exist_ok=True)
            for name, outputs in GENERATORS.items():
                subprocess.run([sys.executable, "-B",
                                str(scratch / f"tools/generate_{name}_vectors.py")],
                               cwd=scratch, check=True, capture_output=True)
                for output in outputs:
                    with self.subTest(generator=name, output=output):
                        self.assertTrue((scratch / output).read_bytes() ==
                                        (ROOT / output).read_bytes(),
                                        f"{output} differs: run make regenerate-vectors")


if __name__ == "__main__":
    unittest.main()
