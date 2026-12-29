# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare two host benchmark binaries with alternating run order."""
import argparse
import json
from pathlib import Path
import re
from statistics import median
import subprocess


def read(text):
    profile, _, rows = text.partition("\n")
    if not profile.startswith("compiler="):
        raise ValueError("Missing benchmark profile")
    rates = {}
    for row in rows.splitlines():
        match = re.fullmatch(r"(.+ bytes=\d+) iterations=(\d+) seconds=(\d+\.\d+) "
                             r"ops/sec=\d+ bytes/sec=\d+", row)
        if not match:
            if "iterations=" in row:
                raise ValueError(f"Incomplete measurement: {row}")
            continue
        label, count, elapsed = match.groups()
        if label in rates or int(count) == 0 or float(elapsed) <= 0:
            raise ValueError(f"Invalid or repeated measurement: {row}")
        rates[label] = int(count) / float(elapsed)
    if not rates:
        raise ValueError("No benchmark measurements")
    return profile, rates


def measure(before, after, samples, run):
    profile = None
    results = {}
    for index in range(samples):
        pair = [None, None]
        for side in (0, 1) if index % 2 == 0 else (1, 0):
            header, rates = run((before, after)[side])
            if profile is None:
                profile = header
                results = {label: {"before": [], "after": []} for label in rates}
            if header != profile or rates.keys() != results.keys():
                raise ValueError("Benchmark profiles or measured cases differ")
            pair[side] = rates
        for label, result in results.items():
            result["before"].append(pair[0][label])
            result["after"].append(pair[1][label])
    for result in results.values():
        changes = [100 * (b / a - 1) for a, b in zip(result["before"], result["after"])]
        center = median(changes)
        result.update(median_change_pct=center, mad_pct=median(abs(c - center) for c in changes))
    return {"profile": profile, "samples": samples, "cases": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=7)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("Expected a positive sample count")

    def run(binary):
        return read(subprocess.check_output([binary.resolve(), *args.arguments], text=True))

    results = measure(args.before, args.after, args.samples, run)
    results.update(before=str(args.before), after=str(args.after), arguments=args.arguments)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
