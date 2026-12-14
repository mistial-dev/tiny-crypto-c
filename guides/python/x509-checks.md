<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check certificate names and validity dates in Python

A certificate can be within its validity period and still have a name
that its issuer was forbidden to certify. To diagnose a rejection, test
the name constraints and the clock separately. This example uses a
synthetic card certificate and two sample rules.

## Choose the name format

A **directory name** identifies a subject or issuer. It contains an
ordered sequence of groups called relative distinguished names (RDNs).
The common name (CN) is one possible attribute in a group. Here, the
common names `A` and `a` match, even though the encoded bytes differ.
Adding a second RDN makes the name longer while keeping it inside
the original directory subtree.

A **GeneralName** includes a tag that tells the reader which kind of
name follows. For example, `82` introduces a DNS name. A DNS subtree
starting with a dot, such as `.test.org`, covers `www.test.org` but
excludes the bare domain `test.org`.

Use [the extension readers](/python/x509-extensions/) to obtain these
values from a certificate. Pass a GeneralName's `encoded` field to
the matching functions so they receive the tag and length too.

## Test the rules and the last valid second

Save this as `checks.py` at the repository root. Run
`python checks.py "$LIB"` with the [Python binding](/python/api/) and
a card or full native build.

```python
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tiny_crypto import Crypto, ParseLimits

crypto = Crypto(sys.argv[1])
limits = ParseLimits(max_input=4096, max_value=4096, max_elements=1024,
                     max_depth=16, work=2_000_000)
card = Path("tests/vectors/twic/synthetic/nexgen/card.der").read_bytes()
der = bytes.fromhex

upper = der("300c310a300806035504030c0141")
lower = der("300c310a300806035504030c0161")
child = der("3018310a300806035504030c0141310a300806035504030c0142")
if not crypto.x509_name_equal(upper, lower, limits):
    raise ValueError("Expected case-insensitive common names to match")
if not crypto.x509_name_within(child, upper, limits):
    raise ValueError("Expected the first RDN to match the directory subtree")

host = der("820c7777772e746573742e6f7267")
domain = der("8208746573742e6f7267")
subtree = der("300b82092e746573742e6f7267")
if not crypto.x509_general_name_within(host, subtree, limits):
    raise ValueError("Expected www.test.org inside .test.org")
if crypto.x509_general_name_within(domain, subtree, limits):
    raise ValueError("The rule requires a label before test.org")

# Wrap the same subtree in a NameConstraints permitted list.
permit_dns = der("300fa00d300b82092e746573742e6f7267")
if not crypto.x509_name_permitted(host, permit_dns, limits):
    raise ValueError("Expected the host to satisfy the DNS rule")
if not crypto.x509_certificate_names_permitted(card, permit_dns, limits):
    raise ValueError("Unexpected DNS restriction on the card")

exclude_card = der("3028a1263024a4223020311e301c06035504030c15"
                   "53796e746865746963204e455847454e2063617264")
if crypto.x509_certificate_names_permitted(card, exclude_card, limits):
    raise ValueError("The card subject matches the excluded directory name")

last = datetime(2028, 1, 1, tzinfo=timezone.utc)
later = last + timedelta(seconds=1)
if crypto.x509_time_compare(last, later) != -1:
    raise ValueError("Expected the last valid second to come first")
seconds = crypto.x509_time_to_unix(last)
if seconds != 1830297600:
    raise ValueError("Unexpected Unix timestamp")
if not crypto.x509_valid_at(card, last, limits):
    raise ValueError("The final second belongs to the validity interval")
if crypto.x509_valid_at(card, later, limits):
    raise ValueError("The certificate should have expired")

print(f"CN match, DNS permitted, valid through {seconds}")
```

Expect `CN match, DNS permitted, valid through 1830297600`.

## Interpret the result

The DNS rule applies only to DNS names. The sample card has no DNS
names, so it passes. The second rule excludes the directory name
`CN=Synthetic NEXGEN card`, which matches the card's subject. The
certificate therefore fails the second check.

Both ends of the validity interval count. This certificate is valid
from midnight UTC on January 1, 2024 through midnight UTC on January 1,
2028. Use timezone-aware `datetime` values with whole seconds. The
binding converts them to UTC. Comparison returns `-1`, `0` or `1`
for earlier, equal or later times.

Each call gets a fresh parsing budget. Name checks reserve space for
256 Unicode code points per side and 32 attributes per RDN by default.
Adjust `scalar_capacity` and `attribute_capacity` by keyword. An
exhausted limit raises `OverflowError`, malformed DER raises
`ValueError`, and an unavailable operation raises `NotImplementedError`.
A `False` result means the check completed and the condition failed.

Before relying on the certificate, [validate its path](/python/x509/)
against your trust anchors and revocation policy.
