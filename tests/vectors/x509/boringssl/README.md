<!--
SPDX-FileCopyrightText: Mistial Dev
SPDX-License-Identifier: GPL-2.0-or-later
-->

# BoringSSL certificate tests

`cases.json` holds cases converted from the certificate chain, CRL, path builder, certificate parsing, signed data, name constraint, name matching, OCSP and EVP signature tests of BoringSSL.
Name cases carry unsigned certificates built around the upstream names.

- Source: <https://github.com/google/boringssl>
- Commit: `9ad24e37bd811266de61a78e96e79b115c74ce1a`
- Licence: Apache-2.0, in `LICENSE`

`tools/import_x509_suites.py` writes `cases.json`. It records the source file
and the upstream verdict of each case, the SHA-256 of each source file, and a
reason code for each upstream item without a case. It copies certificates, CRLs,
public keys and signatures, and no private keys.

`tests/x509/imported_corpus.py` replays the cases. The results of this library
that differ from upstream are in `tests/x509/imported_corpus_review.py`.
