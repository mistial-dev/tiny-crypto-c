<!--
SPDX-FileCopyrightText: Mistial Dev
SPDX-License-Identifier: GPL-2.0-or-later
-->

# ML-DSA verification vectors

`sigver.vectors` holds the 45 external, pure cases of NIST ACVP-Server
`ML-DSA-sigVer-FIPS204` at commit
`3adf0837732eab0f801b387692b2db2166687208`: three valid and twelve
invalid cases for each parameter set. Each line holds the algorithm, public key,
message, signature, context, verdict and `tcId`. `tests/mldsa/verify.c` reads
it. The pre-hash (HashML-DSA) and internal-interface groups are left out because
the library verifies pure ML-DSA.

`tools/convert_fips202_204_vectors.py` writes the file and checks the upstream
digests it lists. See the
[NIST license](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/README.md#license).
The Wycheproof ML-DSA documents are in [`../wycheproof`](../wycheproof/README.md).
