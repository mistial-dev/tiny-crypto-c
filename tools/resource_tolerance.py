# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Allow small toolchain variation in documented resource measurements."""

TOLERANCE_SHARE = 0.02
TOLERANCE_BYTES = 64


def close(expected, measured, floor):
    return abs(measured - expected) <= max(floor, expected * TOLERANCE_SHARE)
