<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# noRevAvail CMS signer

A synthetic P-256 root (`root.der`), a signer certificate carrying noRevAvail
(RFC 9608) (`signer.der`) and an id-data SignedData with a signingCertificateV2
attribute (`signed.p7s`). The certificates are valid from 2026 through 2035.
No CRL exists for this PKI. The private keys were discarded.

OpenSSL 4.1 created the files: `req -x509` for the root, `x509 -req` with
`2.5.29.56=DER:05:00` for the signer and
`cms -sign -binary -cades -nosmimecap -nodetach` for the message.
