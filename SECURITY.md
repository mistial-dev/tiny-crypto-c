<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Security policy

## Supported versions

Security fixes go into the latest release. Upgrade to it before reporting a problem, and check
whether the problem is still there. Fixes for older releases are not planned.

## Report a vulnerability

[Report a vulnerability privately](https://github.com/mistial-dev/tiny-crypto-c/security/advisories/new)
through GitHub. You can also open the repository's **Security** tab and choose
**Report a vulnerability**. If you prefer to discuss the problem in public, open an
[issue](https://github.com/mistial-dev/tiny-crypto-c/issues) instead.

Include:

- the version or commit
- the build options, compiler and target
- the operation you called, with the smallest input that shows the problem
- the result you got and the result you expected
- the standard or test vector that supports the expected result, if there is one

Use test keys and test certificates. Leave out private keys, PINs and card data that belong to
real people.

## What counts as a vulnerability

Examples:

- a certificate, signature, CMS message, CRL or OCSP response accepted when it should be rejected
- a revoked certificate reported as good
- memory corruption, an out-of-bounds read, or a loop that ignores its work limit
- key material exposed through output, uncleared workspaces, or secret-dependent timing in an
  operation documented as constant time

Report these as ordinary issues:

- valid input that is rejected
- an `UNSUPPORTED` or `LIMIT` result, which means that validation did not succeed
- weak algorithms that you enabled or accepted, such as DES, MD5 or SHA-1
- physical attacks, including power analysis and fault injection

## Known problems

Known security problems are tracked in the
[public issues](https://github.com/mistial-dev/tiny-crypto-c/issues). Read
[certificate path validation](docs/x509-path.md) and
[revocation checking](docs/x509-revocation.md) for the checks the library makes and the ones it
leaves to your application.
