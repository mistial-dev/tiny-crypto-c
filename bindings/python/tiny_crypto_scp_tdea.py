# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""The earlier module name of tiny_crypto.scp_tdea."""
import sys

from tiny_crypto import scp_tdea
from tiny_crypto.scp_tdea import *  # noqa: F401,F403

sys.modules[__name__] = scp_tdea
