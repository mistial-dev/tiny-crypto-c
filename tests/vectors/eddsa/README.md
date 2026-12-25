<!--
SPDX-FileCopyrightText: Mistial Dev
SPDX-License-Identifier: GPL-2.0-or-later
-->

# Ed25519 and Ed448 vectors

`tools/generate_eddsa_vectors.py` writes both files. Each line holds the
algorithm, public key, message, signature, context, verdict and case name.
`tests/eddsa/test.c` reads them. `SHA256SUMS` lists the digests.

- `rfc8032.vectors`: the pure Ed25519 and Ed448 vectors of
  [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.txt) sections 7.1 and 7.4,
  from the text with SHA-256
  `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`. The RFC's
  private keys are left out.
- `edge_cases.vectors`: small-order and mixed-order keys, non-canonical
  encodings, out-of-range scalars and Ed448 contexts, computed by the generator.
  The verdicts follow the rules in `src/eddsa_internal.h`.

The Wycheproof documents `ed25519_test.json` and `ed448_test.json` are in
[`../wycheproof`](../wycheproof/README.md).
