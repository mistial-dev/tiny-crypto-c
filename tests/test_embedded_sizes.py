#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Accounting, fixtures and report text of tools/measure_embedded_sizes.py.

The host tests need no cross compiler. The link tests need arm-none-eabi-gcc
and qemu-system-arm and are skipped without them."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import embedded_size_cases as cases  # noqa: E402
import measure_embedded_sizes as sizes  # noqa: E402


def section(name, size, vma, *flags):
    return {"name": name, "size": size, "vma": vma, "lma": 0, "flags": set(flags)}


class AccountingTests(unittest.TestCase):
    def test_flash_counts_loaded_sections_and_ram_counts_data_and_bss(self):
        sections = [section(".text", 100, 0, "CONTENTS", "ALLOC", "LOAD"),
                    section(".data", 8, 0x20000000, "CONTENTS", "ALLOC", "LOAD"),
                    section(".bss", 32, 0x20000008, "ALLOC"),
                    section(".comment", 50, 0, "CONTENTS")]
        self.assertEqual(sizes.memory(sections, 0x20000000), (108, 40))

    def test_document_table_is_replaced_between_its_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "page.md"
            path.write_text("a\n<!-- sizes:x -->\nold\n<!-- /sizes:x -->\nb\n")
            sizes.update_document(path, "x", "new\n")
            self.assertEqual(path.read_text(),
                             "a\n<!-- sizes:x -->\n\nnew\n\n<!-- /sizes:x -->\nb\n")
            with self.assertRaises(SystemExit):
                sizes.update_document(path, "absent", "new\n")

    def test_link_only_rows_report_no_ram_or_stack(self):
        report = {"label": "L", "compiler": "c", "flags": ["-mx"], "rows": [
            {"label": "p", "flash": 1234, "input_data": 5, "static_ram": 9, "stack": None,
             "linked_only": True}]}
        lines = sizes.table(report).strip().splitlines()[-3:]
        # Padded as mdformat writes GFM tables, so --update-doc output stays unchanged.
        self.assertEqual(lines, [
            "| Program | Flash | Program constants | Static RAM | Stack |",
            "| ------- | ----: | ----------------: | ---------: | ----: |",
            "| p       | 1,234 |                 5 |          - |     - |"])


class ComparisonTests(unittest.TestCase):
    DOCUMENT = ("<!-- sizes:x -->\n"
                "`gcc 13`\n"
                "| Program | Flash | Program constants | Static RAM | Stack |\n"
                "| ------- | ----: | ----------------: | ---------: | ----: |\n"
                "| p       | 10,000 |                5 |        100 | 1,000 |\n"
                "<!-- /sizes:x -->\n")

    def differences(self, **figures):
        row = {"label": "p", "flash": 10000, "input_data": 5, "static_ram": 100,
               "stack": 1000, "linked_only": False} | figures
        return sizes.differences(self.DOCUMENT, "x", {"rows": [row]})

    def test_small_differences_pass_and_large_ones_are_named(self):
        self.assertEqual(self.differences(flash=10200, stack=1064), [])
        self.assertEqual(self.differences(stack=None), [])
        self.assertEqual(len(self.differences(flash=10201, stack=1680)), 2)

    def test_added_and_removed_programs_are_reported(self):
        self.assertEqual(len(self.differences(label="q")), 2)

    def test_compiler_change_keeps_program_checks_without_comparing_sizes(self):
        self.assertEqual(sizes.documented_compiler(self.DOCUMENT, "x"), "gcc 13")
        report = {"rows": [{"label": "p", "flash": 12000, "input_data": 5,
                            "static_ram": 100, "stack": 1000, "linked_only": False}]}
        self.assertEqual(sizes.differences(self.DOCUMENT, "x", report),
                         ["x: p: flash is 12000, documented 10000"])
        self.assertEqual(sizes.differences(self.DOCUMENT, "x", report,
                                           compare_values=False), [])
        report["rows"][0]["label"] = "q"
        self.assertEqual(len(sizes.differences(self.DOCUMENT, "x", report,
                                               compare_values=False)), 2)


class BudgetTests(unittest.TestCase):
    def test_budget_checks_each_resource_and_rejects_missing_cases(self):
        row = {"case": "small", "flash": 200, "static_ram": 100, "stack": 50,
               "linked_only": False}
        reports = {"arm": {"rows": [row]}}
        budgets = {"targets": {"arm": {"small": {"flash": 200,
                                                  "static_ram": 100, "stack": 50}}}}
        self.assertEqual(sizes.budget_differences(reports, budgets), [])
        for metric in ("flash", "static_ram", "stack"):
            row[metric] += 1
            self.assertIn(metric, sizes.budget_differences(reports, budgets)[0])
            row[metric] -= 1
        budgets["targets"]["arm"]["other"] = {"flash": 1}
        self.assertIn("arm/other: budgeted and not measured",
                      sizes.budget_differences(reports, budgets))
        del budgets["targets"]["arm"]["small"]
        self.assertIn("arm/small: missing resource budget",
                      sizes.budget_differences(reports, budgets))

    def test_link_only_budget_checks_flash_without_claiming_ram_or_stack(self):
        reports = {"arm": {"rows": [{"case": "piv", "flash": 200,
                                     "static_ram": 0, "stack": None, "linked_only": True}]}}
        budgets = {"targets": {"arm": {"piv": {"flash": 200}}}}
        self.assertEqual(sizes.budget_differences(reports, budgets), [])


class FixtureTests(unittest.TestCase):
    def test_rsa_fixture_is_a_2048_bit_key_and_signature(self):
        tbs, modulus, exponent, signature = cases.rsa_certificate(
            "algorithms/root_rsa2048_sha256.pem")
        self.assertEqual((len(modulus), len(signature)), (256, 256))
        self.assertEqual(exponent, b"\x01\x00\x01")
        self.assertEqual(tbs[0], 0x30)
        # The certificate's own signature proves the three parts belong together.
        encoded = pow(int.from_bytes(signature, "big"), 65537, int.from_bytes(modulus, "big"))
        import hashlib
        self.assertTrue(encoded.to_bytes(256, "big").endswith(hashlib.sha256(tbs).digest()))


ARM = shutil.which("arm-none-eabi-gcc") and shutil.which("qemu-system-arm")


@unittest.skipUnless(ARM, "needs arm-none-eabi-gcc and qemu-system-arm")
class LinkTests(unittest.TestCase):
    def measure(self, *arguments):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            result = subprocess.run(
                [sys.executable, ROOT / "tools/measure_embedded_sizes.py", "--run",
                 "--json", report, *arguments], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(report.read_text())

    def test_selecting_one_function_links_a_smaller_image_that_answers(self):
        report = self.measure("--target", "stm32wb55", "--case", "empty", "--case", "sha256")
        empty, sha256 = report["stm32wb55"]["rows"]
        self.assertLess(empty["flash"], 512)
        self.assertLess(empty["flash"], sha256["flash"])
        self.assertTrue(sha256["verified"])
        self.assertGreater(sha256["stack"], empty["stack"])

    def test_a_wrong_answer_fails_the_run(self):
        """The emulator run must reject a program whose check fails."""
        with tempfile.TemporaryDirectory() as directory:
            target = sizes.TARGETS["stm32wb55"]
            entry = Path(directory) / "wrong.c"
            entry.write_text("int main(void) { return 1; }\n")
            image = sizes.link(target, shutil.which("arm-none-eabi-gcc"), Path(directory),
                               [], entry, watermark=True)
            with self.assertRaises(SystemExit):
                sizes.stack_watermark(target, image)


if __name__ == "__main__":
    unittest.main()
