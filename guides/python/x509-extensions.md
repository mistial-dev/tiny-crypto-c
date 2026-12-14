<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read X.509 certificate extensions in Python

When choosing an issuer for a certificate, check two extensions first.
**Basic Constraints** tells you whether the issuer claims to be a
certificate authority (CA) and how many intermediate CAs it allows.
**Key Usage** lists the types of operation the certificate permits.

For example, a CA with a path length of zero can sign a server
certificate directly. Adding a conventional intermediate CA between the
two would exceed that limit. [RFC 5280 section 4.2.1.9](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.9)
counts intermediate CAs and excludes self-issued certificates.

## Pass the bytes inside the extension

Each extension has an object identifier (OID) that identifies its type
and an OCTET STRING called `extnValue` that holds its encoded value.
Use the OID to choose the reader. Pass the contents of `extnValue`,
including the inner [DER](/python/der/) tag and length.

For example, an outer OCTET STRING `04 04 03 02 01 06` contains four
bytes. Remove the outer `04 04` and pass `03 02 01 06` to
`x509_key_usage`. The inner `03` identifies a BIT STRING.

## Check a set of sample values

These are separate synthetic values. The CA, leaf and server examples
represent different roles. Save the program as `extensions.py` and run
`python extensions.py "$LIB"` with the [full Python build](/python/api/).

```python
import sys
from tiny_crypto import CertificateKeyUsage, Crypto, ParseLimits

crypto = Crypto(sys.argv[1])
limits = ParseLimits(max_input=64, max_value=48, max_elements=8, max_depth=4, work=0)
der = bytes.fromhex

ca = crypto.x509_basic_constraints(der("30060101ff020100"), limits)
leaf = crypto.x509_basic_constraints(der("3000"), limits)
if not ca.ca or ca.path_length != 0 or leaf.ca or leaf.path_length is not None:
    raise ValueError("Unexpected CA or leaf constraints")

usage = crypto.x509_key_usage(der("03020106"), limits)
expected = CertificateKeyUsage.CERT_SIGN | CertificateKeyUsage.CRL_SIGN
if usage != expected:
    raise ValueError("Expected certificate and revocation list signing")

# Compare the issuer's subject identifier with the child's authority identifier.
issuer_id = crypto.x509_subject_key_identifier(der("0403aabbcc"), limits)
authority = crypto.x509_authority_key_identifier(der("30058003aabbcc"), limits)
if issuer_id != der("aabbcc") or authority.key_identifier != issuer_id:
    raise ValueError("Key identifiers differ")

purposes = crypto.x509_extended_key_usage(
    der("300f06082b0601050507030106032a0304"), limits, max_purposes=2)
server_auth = der("2b06010505070301")
if purposes != (server_auth, der("2a0304")):
    raise ValueError("Expected server authentication followed by 1.2.3.4")

names = crypto.x509_name_constraints(der("300fa00d300b82092e746573742e6f7267"), limits)
if names.permitted != der("300b82092e746573742e6f7267") or names.excluded is not None:
    raise ValueError("Expected one permitted subtree for .test.org")

policy = crypto.x509_policy_constraints(der("3003800100"), limits)
if policy.require_explicit_policy != 0 or policy.inhibit_policy_mapping is not None:
    raise ValueError("Unexpected policy constraints")

try:
    crypto.x509_basic_constraints(der("3003020100"), limits)
except ValueError:
    pass
else:
    raise AssertionError("Accepted a path limit without CA status")

print(f"CA path {ca.path_length}, usage {int(usage)}, {len(purposes)} purposes")
```

Expect `CA path 0, usage 96, 2 purposes`. The mask combines two flags,
`CERT_SIGN` (32) and `CRL_SIGN` (64). Test individual flags with
`usage & CertificateKeyUsage.CERT_SIGN`.

## Interpret zero, absent fields and unknown purposes

- **Basic Constraints** returns `None` for an absent path limit. In
  `3000`, the sequence is present and empty, so the CA flag defaults to
  false. The final test adds a path limit without setting the CA flag,
  which makes the extension malformed.
- **Policy Constraints** uses `None` for an absent skip count. A zero
  count means the requirement applies immediately. Test for `is None`
  when you need to distinguish the two.
- **Extended Key Usage** returns the contents of each OID in order. The
  second OID, `1.2.3.4`, stands for an unfamiliar purpose. Compare the
  exact OID your application requires. The `max_purposes` argument caps
  temporary storage. If the list exceeds the cap, the call raises
  `OverflowError` and returns no partial list.

## Decide whether to trust a certificate

Matching key identifiers help you select an issuer candidate. The
permitted and excluded fields hold encoded lists of subtrees. The example
checks their bytes. To decide whether the chain and its constraints
authorize a certificate, [validate the certificate path](/python/x509-path/)
against your trust anchors and policy.

The returned byte views keep the original immutable input alive. A
malformed value raises `ValueError`, an exhausted parsing limit raises
`OverflowError`, and a reader disabled in the native build raises
`NotImplementedError`.
