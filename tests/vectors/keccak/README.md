<!--
SPDX-FileCopyrightText: Mistial Dev
SPDX-License-Identifier: GPL-2.0-or-later
-->

# SHA-3 and SHAKE vectors

`fips202.vectors` holds the byte-aligned functional tests of NIST ACVP-Server
`SHA3-256-2.0` (151), `SHA3-512-2.0` (86), `SHAKE-128-FIPS202` (269) and
`SHAKE-256-FIPS202` (41) at commit
`3adf0837732eab0f801b387692b2db2166687208`. Each line holds the
algorithm, message, output and `tcId`. `tests/keccak/test.c` reads it.

`tools/convert_fips202_204_vectors.py` writes the file and checks the upstream
digests it lists. See the
[NIST license](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/README.md#license).
