#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""AVR flash placement and reads are declared once, in src/progmem_internal.h."""
from pathlib import Path
import re
import unittest

SOURCES = Path(__file__).resolve().parents[1] / "src"
AVR_ACCESS = re.compile(r"avr/pgmspace\.h|\bPROGMEM\b|\bpgm_read|\bmemcpy_P\b|\bpgm_get_far")


class FlashTableTests(unittest.TestCase):
    def test_only_progmem_header_names_avr_flash_access(self):
        found = []
        for path in sorted(SOURCES.rglob("*.[ch]")):
            if path.name == "progmem_internal.h":
                continue
            # Comments may name PROGMEM.
            code = re.sub(r"/\*.*?\*/|//[^\n]*", "", path.read_text(), flags=re.DOTALL)
            if AVR_ACCESS.search(code):
                found.append(path.relative_to(SOURCES).as_posix())
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
