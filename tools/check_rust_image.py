# SPDX-License-Identifier: GPL-2.0-or-later
"""Check a linked embedded image against limits in the Rust build report."""

import argparse
import json
from pathlib import Path
import subprocess


def image_usage(image, size_tool):
    result = subprocess.check_output([size_tool, "-B", image], text=True)
    lines = result.splitlines()
    if len(lines) != 2 or lines[0].split()[:3] != ["text", "data", "bss"]:
        raise ValueError(f"unexpected Berkeley size output: {result!r}")
    text, data, bss = map(int, lines[1].split()[:3])
    return {"flash_bytes": text + data, "static_ram_bytes": data + bss}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("--size-tool", default="arm-none-eabi-size")
    args = parser.parse_args()
    configuration = json.loads(args.report.read_text())
    if configuration["schema"] != 1:
        parser.error("unsupported build report version")
    limits = configuration["limits"] or {}
    usage = image_usage(args.image, args.size_tool)
    failures = []
    for kind, used in usage.items():
        limit = limits.get(kind)
        if limit is not None and used > limit:
            failures.append(f"{kind}: {used} bytes exceeds {limit}")
        print(f"{kind}: {used}")
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
