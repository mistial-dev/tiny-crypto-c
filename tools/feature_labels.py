#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Require the class label of cmake/features.json on public declarations.

A classed feature is declared by its config.h default and by every public name
its "symbols" patterns match. Each declaration carries the feature's label in
the comment above it. --write adds the missing labels."""
import argparse
from pathlib import Path
import re
import sys
import textwrap

import feature_registry

ROOT = Path(__file__).resolve().parents[1]
COLUMNS = 100
# Lines that belong to a declaration and sit between its comment and its name.
PREFIX = re.compile(r"\s*(#\s*(if|ifdef|ifndef)\b.*|template\b.*|(TC_CPP_NODISCARD|static|inline|"
                    r"constexpr)[\w\s:<>\*&]*|TC_FFI_API[\w\s\*]*TC_FFI_CALL)$")
CONTINUED_CONDITION = re.compile(r"\\\s*$")
# Macros that are part of an algorithm's interface. Other macros are switches
# and derived values.
PUBLIC_CONSTANT = re.compile(r"#define TC_\w*(KEYLEN\w*|TAG_LEN)\b")


def headers():
    return sorted((ROOT / "src" / "tiny_crypto").glob("*.h")) + \
        sorted((ROOT / "src" / "tiny_crypto").glob("*.hpp")) + \
        [ROOT / "ffi" / "tiny_crypto" / "ffi.h"]


def declaration_patterns(symbol):
    return [
        # A function, also with its return type or prefix on the line above.
        re.compile(r"^(?!(?:return|else|if|while|for|switch|case)\b)"
                   r"(?:[A-Za-z_][\w:<>]*[\s\*&]+)*(?:%s)\s*\(" % symbol),
        re.compile(r"^\s*#\s*define\s+(?:%s)\b" % symbol),
        re.compile(r"^(?:template\s*<.*>\s*)?(?:class|struct)\s+(?:%s)\b(?!\s*;)" % symbol),
        re.compile(r"^\s*(?:using\s+(?:%s)\s*=|typedef\s.*\b(?:%s)\s*;)" % (symbol, symbol)),
        # An enumerator on its own line or in a one-line enum.
        re.compile(r"^\s+(?:%s)\s*(?:=[^,;(]*)?(?:,|\s*/\*.*)?$" % symbol),
        re.compile(r"^(?:typedef\s+)?enum\b[^;]*\{[^}]*\b(?:%s)\b" % symbol),
    ]


def comment_lines(lines):
    """The indexes of lines that start inside a block comment or open one."""
    inside, result = False, set()
    for index, line in enumerate(lines):
        if inside or line.lstrip().startswith(("/*", "//")):
            result.add(index)
        opened, closed = line.rfind("/*"), line.rfind("*/")
        if opened > closed:
            inside = True
        elif closed >= 0:
            inside = False
    return result


def attached(lines, comments, index, own):
    """Return (comment span or None, line before which a new comment belongs)."""
    top = index
    above = index - 1
    while above >= 0:
        line = lines[above]
        if above in comments and line.rstrip().endswith("*/"):
            start = above
            while "/*" not in lines[start]:
                start -= 1
            if not lines[start].lstrip().startswith("/*"):
                break
            return (start, above), top
        if CONTINUED_CONDITION.search(line):
            above -= 1
            continue
        if line.lstrip().startswith("#") and re.match(r"\s*#\s*(if|ifdef|ifndef)\b", line):
            top, above = above, above - 1
        elif PREFIX.match(line):
            top, above = above, above - 1
        elif any(pattern.search(line) for pattern in own) or \
                re.match(r"\s*#\s*(elif|else)\b", line):
            # A sibling declaration of the same name in a conditional chain.
            above -= 1
        else:
            break
    return None, top


def declarations(path, lines, feature):
    """Yield (line index, sibling patterns) for each declaration of the feature."""
    comments = comment_lines(lines)
    # config.h sections declare features through their defaults alone.
    symbols = [] if path.name.startswith("config_") else feature.get("symbols", [])
    patterns = [p for s in symbols for p in declaration_patterns(s)]
    default = re.compile(r"^#define %s\b" % feature["macro"])
    for index, line in enumerate(lines):
        if index in comments:
            continue
        if default.match(line) and index and lines[index - 1] == "#ifndef " + feature["macro"]:
            yield index, [default]
        elif line.startswith("#") and not PUBLIC_CONSTANT.match(line):
            continue
        elif any(pattern.search(line) for pattern in patterns):
            yield index, patterns


def normalized(lines, span):
    text = " ".join(line.strip().lstrip("/*").strip() for line in lines[span[0]:span[1] + 1])
    return " ".join(text.replace("*/", " ").split())


def add_label(lines, span, top, label):
    if span is None:
        indent = re.match(r"\s*", lines[top])[0]
        wrapped = textwrap.wrap(label, COLUMNS - len(indent) - 7, break_long_words=False,
                                break_on_hyphens=False)
        block = [indent + "/** " + wrapped[0]] + [indent + " * " + part for part in wrapped[1:]]
        block[-1] += " */"
        lines[top:top] = block
        return
    start, end = span
    indent = re.match(r"\s*", lines[start])[0]
    wrapped = textwrap.wrap(label, COLUMNS - len(indent) - 6, break_long_words=False,
                            break_on_hyphens=False)
    body = lines[end].rstrip()[:-2].rstrip()
    closes_alone = body.strip() in ("", "*")
    block = [] if closes_alone else [body]
    block += [indent + " * " + part for part in wrapped]
    if closes_alone:
        block.append(indent + " */")
    else:
        block[-1] += " */"
    lines[end:end + 1] = block


def process(write):
    """Return missing labels as (header, line number, macro). Add them when write is set."""
    classed = [f for f in feature_registry.load()["features"] if "class" in f]
    missing, seen = [], set()
    for path in headers():
        lines = path.read_text().split("\n")
        changed = False
        for feature in classed:
            label = feature_registry.label(feature)
            # Bottom up, so that an insertion keeps the indexes above it.
            for index, own in reversed(list(declarations(path, lines, feature))):
                seen.add(feature["macro"])
                span, top = attached(lines, comment_lines(lines), index, own)
                if span and label in normalized(lines, span):
                    continue
                missing.append((path.relative_to(ROOT).as_posix(), index + 1, feature["macro"]))
                if write:
                    add_label(lines, span, top, label)
                    changed = True
        if changed:
            path.write_text("\n".join(lines))
    return missing, seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="add the missing labels")
    arguments = parser.parse_args()
    missing, _ = process(arguments.write)
    for name, line, macro in missing:
        print("%s:%d lacks the label of %s" % (name, line, macro))
    return int(bool(missing) and not arguments.write)


if __name__ == "__main__":
    sys.exit(main())
