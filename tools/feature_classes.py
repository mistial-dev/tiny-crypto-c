#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the feature class table of docs/configuration.md from cmake/features.json.

tests/test_doc_sync.py fails while the document differs from the registry."""
import argparse
from pathlib import Path

import feature_registry

DOCUMENT = Path(__file__).resolve().parents[1] / "docs" / "configuration.md"
BEGIN = "<!-- feature-classes:begin -->\n\n"
END = "<!-- feature-classes:end -->"


def updated(text):
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    return head + BEGIN + feature_registry.class_table() + "\n" + END + tail


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail when the table is stale")
    arguments = parser.parse_args()
    text = DOCUMENT.read_text()
    result = updated(text)
    if arguments.check:
        return int(result != text)
    DOCUMENT.write_text(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
