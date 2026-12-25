<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Migrating to 4.0

Version 4.0 is under development. Each entry gives the change, the reason for it and the option
that restores the earlier behavior. Rebuild every C and C++ consumer, because public structures have
new fields. Zero-initialized fields select the default checks.

## Trust anchor certificates

An anchor record built from a certificate now fails path validation with `TC_X509_PATH_INVALID` when
the certificate is outside its validity period, says `cA` FALSE, or is version 3 without a critical
`basicConstraints`. Earlier versions used only its name, key and path controls, so a non-CA or
retired root could vouch for other certificates. RFC 5280 sections 4.2.1.9 and 6.2 support the
checks ([#100](https://github.com/mistial-dev/tiny-crypto-c/issues/100),
[#101](https://github.com/mistial-dev/tiny-crypto-c/issues/101)).

Some older roots fail, including YubiKey attestation roots without `basicConstraints`. To keep one,
set `TC_X509_PATH_ALLOW_EXPIRED_ANCHOR`, `TC_X509_PATH_ALLOW_NON_CA_ANCHOR` or
`TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS` in the path options and in the CRL signer policy.

`TC_X509_store_anchor` gained `certificate_version`, `not_before` and `not_after`. Records built by
`TC_X509_store_anchor_from_certificate` and `TC_X509_trust_anchor_next` fill them. If you build
records by hand from certificates, set them too, or leave `certificate_version` zero for a name and
key.
