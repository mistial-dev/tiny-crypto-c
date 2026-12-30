# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""The earlier module name of tiny_crypto.osdp."""
import sys

from tiny_crypto import osdp
from tiny_crypto.osdp import *  # noqa: F401,F403

sys.modules[__name__] = osdp
