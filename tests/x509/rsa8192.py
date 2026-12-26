# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the synthetic RSA-8192 root with and without TC_RSA_ENABLE_VERIFY_8192.

The root signs itself and is its own anchor, so the path verifies one RSA-8192
signature. Without the option the key size is unsupported.
"""
import argparse
from pathlib import Path

from path_corpus import run_values

# Inside the certificate's validity period.
AT = "2027-01-01T00:00:00+00:00"


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reader", type=Path, required=True, help="default path reader")
    parser.add_argument("--reader-8192", type=Path, required=True, help="reader with the option")
    parser.add_argument("--corpus", type=Path, required=True, help="tests/vectors/x509")
    args = parser.parse_args()
    root = (args.corpus / "synthetic/algorithms/root_rsa8192_sha256.der").read_bytes()
    values = [("TC_X509_TARGET", root), ("TC_X509_ANCHOR_0", root)]
    run_values(args.reader, values, ("unsupported", None), AT, None)
    run_values(args.reader_8192, values, ("valid", None), AT, None)


if __name__ == "__main__":
    main()
