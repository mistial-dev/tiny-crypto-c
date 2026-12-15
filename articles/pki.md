# X.509 certificate validation and CMS signatures

Suppose a vendor sends a firmware image, a detached CMS signature and a
certificate chain. The signature can establish that the image matches
the signer's key. To approve the update, your device also needs a reason
to trust that key for firmware releases.

Start with a policy you control. Choose the trusted issuers, the allowed
signing purpose, the evaluation time and the revocation evidence you
require. An intermediate certificate from the vendor can help build the
chain. Keep your approved trust anchors in a separate store.

## Read the original bytes

Certificates use a binary format called DER (Distinguished Encoding Rules).
Decode each certificate and retain its original bytes. A signature covers
a specific encoding of the certificate body. Reconstructing a certificate
from the fields you displayed can change those bytes.

For a detached Cryptographic Message Syntax (CMS) signature, supply the
original image separately. Keep the verified bytes stable through
installation. If the device reads the image from storage a second time,
protect that storage against replacement between the two reads.

| Task | Language guide |
| --- | --- |
| Decode a DER value | [C](/c/der/) · [C++](/cpp/der/) · [Rust](/rust/der/) · [Python](/python/der/) · [.NET](/dotnet/der/) |
| Check a certificate signature with an issuer key | [C](/c/x509/#x509-crypto) · [C++](/cpp/x509/#x509-crypto) · [Rust](/rust/x509/#x509-crypto) · [Python](/python/x509/#x509-crypto) · [.NET](/dotnet/x509/#x509-crypto) |
| Read CMS SignedData | [C](/c/cms/) · [C++](/cpp/cms/) · [Rust](/rust/cms/) · [Python](/python/cms/) · [.NET](/dotnet/cms/) |

## Build a path to a trusted issuer

Consider three certificates. Your approved root issued an intermediate
certificate. The intermediate issued the vendor's signing certificate,
often called the *leaf*.

- If you already know the path, the C path validator takes the intermediate
  first and the leaf last. Supply the trust anchor separately.
- If you have a collection of possible issuers, the Python
  `validate_certificate` example starts with the leaf and searches the
  supplied trust data for a path.

Check that the path ends at an approved anchor and passes the constraints
for the intended use. A certificate issued for a different purpose can
have a valid signature. Enforce your firmware signing policy before
approving the update.

| Task | Language guide |
| --- | --- |
| Configure trust anchors | [C](/c/x509/#x509-trust-anchors) · [C++](/cpp/x509/#x509-trust-anchors) · [Rust](/rust/x509/#x509-trust-anchors) · [Python](/python/x509/#x509-trust-anchors) · [.NET](/dotnet/x509/#x509-trust-anchors) |
| Manage trust records | [C](/c/x509/#x509-store) · [C++](/cpp/x509/#x509-store) · [Rust](/rust/x509/#x509-store) · [Python](/python/x509/#x509-store) · [.NET](/dotnet/x509/#x509-store) |
| Validate the path | [C](/c/x509/#x509-path) · [C++](/cpp/x509/#x509-path) · [Rust](/rust/x509/#x509-path) · [Python](/python/x509/#x509-path) · [.NET](/dotnet/x509/#x509-path) |

## Establish revocation status

Use the same path and evaluation time for revocation checks. The issuer of
the leaf can revoke the leaf. The root can revoke the intermediate. A list
covering only the leaf leaves the intermediate's status unresolved.

A certificate revocation list (CRL) covers a set of certificates. Verify
the list's signature, scope and dates before looking up a serial number.
With the Online Certificate Status Protocol (OCSP), check the responder's
authority and signature, match the response to the certificate and issuer,
and check the response time against your freshness policy.

Keep a positive revocation result distinct from an inability to establish
status. For example, a revoked signing key requires a different response
from an expired CRL. If policy requires current evidence, hold the update
until every required check succeeds.

**Check CRLs and OCSP responses** · [C](/c/revocation/) · [C++](/cpp/revocation/) · [Rust](/rust/revocation/) · [Python](/python/revocation/) · [.NET](/dotnet/revocation/)

## Verify the image and test the decision

Check the CMS signature with the accepted signer's key. If signed
attributes are present, verify the signature over those attributes and
match their message digest to the image. Accept the update only when the
same signer passes your trust policy and the content checks.

**Validate CMS content** · [C](/c/cms/#validation) · [C++](/cpp/cms/#validation) · [Rust](/rust/cms/#validation) · [Python](/python/cms/#validation) · [.NET](/dotnet/cms/#validation)

Use a known good package as a control. Change one input at a time.

| Change | Expected result |
| --- | --- |
| Flip a bit in the detached image. | Content verification fails even though the certificate path is unchanged. |
| Remove the only trusted anchor for this chain. | The signer has no trusted path even though the image still matches the signature. |
| Supply only an expired CRL where a current one is required. | The device cannot establish current status. |
| Exhaust the verification work budget. | Verification stops and the update stays pending. |

See the [certificate test collections](/verification/#certificates-and-card-credentials)
for more examples and the [PKI standards](/standards/#certificates-and-signed-content)
for the rules behind each check.
