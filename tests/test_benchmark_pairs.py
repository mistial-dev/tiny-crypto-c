# SPDX-License-Identifier: GPL-2.0-or-later
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import benchmark_pairs as pairs


class PairTests(unittest.TestCase):
    def test_read(self):
        row = "SHA-256 bytes=0 iterations=10 seconds=0.500000 ops/sec=20 bytes/sec=0"
        self.assertEqual(pairs.read("compiler=clang\n" + row),
                         ("compiler=clang", {"SHA-256 bytes=0": 20.0}))
        for text in ("", row, "compiler=x", "compiler=x\n" + row + "\n" + row,
                     "compiler=x\n" + row.replace("0.500000", "0.000000")):
            with self.assertRaises(ValueError):
                pairs.read(text)

    def test_order_and_inventory(self):
        calls = []

        def run(binary):
            calls.append(binary)
            return "compiler=x", {"test": 1 if binary == "a" else 2}

        report = pairs.measure("a", "b", 3, run)
        self.assertEqual(report["samples"], 3)
        self.assertEqual(report["profile"], "compiler=x")
        results = report["cases"]
        self.assertEqual(calls, list("abbaab"))
        self.assertEqual(results["test"]["median_change_pct"], 100)
        self.assertEqual(results["test"]["mad_pct"], 0)
        for changes in (("compiler=y", {"test": 2}), ("compiler=x", {"other": 2})):
            with self.assertRaises(ValueError):
                pairs.measure("a", "b", 1, lambda name: run(name) if name == "a" else changes)


if __name__ == "__main__":
    unittest.main()
