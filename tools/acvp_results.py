# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared pieces of the vector converters and generators."""


def text(data):
    """Lowercase hex as the record files write it, "-" when empty."""
    return data.hex() or "-"


def answers(expected):
    """Map (tgId, tcId) to the expected result of an expectedResults.json."""
    return {(group["tgId"], case["tcId"]): case
            for group in expected["testGroups"] for case in group["tests"]}
