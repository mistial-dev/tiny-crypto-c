# SPDX-License-Identifier: GPL-2.0-or-later
"""Match key derivation results to the published test values."""
import re
import subprocess


def execute(page, command, **options):
    if page.stem not in ("kdf", "pbkdf2"):
        subprocess.run(command, check=True, **options)
        return
    expected, = re.findall(r"^```text\n(.*?)^```", page.read_text(), re.M | re.S)
    result = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=True, **options)
    if result.stdout.splitlines() != expected.splitlines():
        raise ValueError(f"{page} produced {result.stdout!r}, expected {expected!r}")
    print(result.stdout, end="")
