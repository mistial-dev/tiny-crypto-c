# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""The Crypto entry point to the installed library."""

from ._session import _bind_library, StrPath
from ._abi import _SIGNATURES
from .apdu import _ApduMethods
from .asymmetric import _AsymmetricMethods
from .ciphers import _CiphersMethods
from .cms import _CmsMethods
from .cvc import _CvcMethods
from .der import _DerMethods
from .identity import _IdentityMethods
from .kdf import _KdfMethods
from .mac import _MacMethods
from .piv import _PivMethods
from .piv_link import _PivLinkMethods
from .piv_sm import _PivSmMethods
from .proof import _ProofMethods
from .report import _ReportMethods
from .store import _StoreMethods
from .tlv import _TlvMethods
from .twic_ccl import _TwicCclMethods
from .x509 import _X509Methods


class Crypto(_ApduMethods, _AsymmetricMethods, _CiphersMethods, _CmsMethods, _CvcMethods, _DerMethods, _IdentityMethods, _KdfMethods, _MacMethods, _PivMethods, _PivLinkMethods, _PivSmMethods, _ProofMethods, _ReportMethods, _StoreMethods, _TlvMethods, _TwicCclMethods, _X509Methods):
    """Open the native library and check the ABI version and shared record layouts.

    Args:
        path: Absolute path to the trusted shared library, as a string or path-like object.

    Raises:
        OSError: The dynamic loader cannot open the library or a dependency.
        RuntimeError: The ABI version or a record layout is incompatible.

    Example:
        With SHA-256 enabled, hash the exact bytes of a message::

            crypto = Crypto(library_path)
            fingerprint = crypto.digest(Digest.SHA256, b"sample")
            assert len(fingerprint) == 32

    Use each stateful object in a with block to release its workspace on error.
    Closing a native workspace leaves Python-owned copies of keys intact.
    """

    def __init__(self, path: StrPath) -> None:
        bind = _bind_library(path)
        self._ops = {name: bind(name, result, *args)
                     for name, (result, args) in _SIGNATURES.items()}
