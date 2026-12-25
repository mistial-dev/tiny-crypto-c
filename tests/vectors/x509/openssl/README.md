<!--
SPDX-FileCopyrightText: Mistial Dev
SPDX-License-Identifier: GPL-2.0-or-later
-->

# OpenSSL certificate tests

`cases.json` holds cases converted from test/recipes/25-test_verify.t, the S/MIME certificates, one DER decoding fixture and the EVP RSA and ECDSA tests of OpenSSL, the OCSP response and CMS attribute tests, plus
hostname and IP address checks of its name constraint certificates.

- Source: <https://github.com/openssl/openssl>
- Commit: `7c7d4fdd966d4b73fb65ca769f433797120854b3`
- Licence: Apache-2.0, in `LICENSE.txt`

`tools/import_x509_suites.py` writes `cases.json`. It records the source file
and the upstream verdict of each case, the SHA-256 of each source file, and a
reason code for each upstream item without a case. It copies certificates, CRLs,
public keys and signatures, and no private keys.

`tests/x509/imported_corpus.py` replays the cases. The results of this library
that differ from upstream are in `tests/x509/imported_corpus_review.py`.
