# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""The earlier module name of tiny_crypto.scp03."""
import sys

from tiny_crypto import scp03
from tiny_crypto.scp03 import *  # noqa: F401,F403

sys.modules[__name__] = scp03
