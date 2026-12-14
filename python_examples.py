# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the published Python programs with the matching native library."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from lesson import execute


def programs(source):
    # A block that takes a library argument starts a fresh program. Later
    # fragments share the imports and variables from the preceding block.
    blocks = re.findall(r"^```python\n(.*?)^```", source.read_text(), re.M | re.S)
    if not blocks:
        raise SystemExit(f"{source} needs a runnable Python example")
    parts = []
    for block in blocks:
        if parts and "sys.argv[1]" in block:
            yield "\n".join(parts)
            parts = []
        parts.append(block)
    yield "\n".join(parts)


library = Path(sys.argv[1]).resolve()
native = Path(sys.argv[2]).resolve(strict=True)
binding = library / "bindings/python"
sources = sorted(Path("guides/python").glob("*.md"))
sources.extend([binding / "README.md", library / "docs/ffi.md"])
env = dict(os.environ, PYTHONPATH=str(binding), PYTHONNOUSERSITE="1")
env.pop("PYTHONOPTIMIZE", None)
with tempfile.TemporaryDirectory() as directory:
    script = Path(directory) / "lesson.py"
    count = 0
    for source in sources:
        for number, program in enumerate(programs(source), 1):
            print(source, number, flush=True)
            script.write_text(program)
            execute(source, [sys.executable, "-B", script, native], program=program, cwd=library, env=env)
            count += 1
    print(f"Ran {count} Python examples")
