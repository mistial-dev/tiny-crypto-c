<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check a card certificate with OCSP in .NET

A successful Online Certificate Status Protocol (OCSP) response carries
signed status information. Pass the response for the card certificate
(the leaf) to `Validation.ValidateCardCertificate`. Supply separate evidence
for the certificate authority (CA) that issued it.
Set a bound on the response search with `maxResponses`.

## Combine leaf OCSP with an issuer CRL

Run this [console example](/dotnet/examples/) from the source root. The
synthetic fixture supplies a good response for the card and a root CRL for
the issuer. It requires no network access.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

byte[] Read(string file) =>
    File.ReadAllBytes(Path.Combine("tests/vectors/twic/synthetic/nexgen", file));
var at = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
byte[] root = Read("root.der");
var trust = new ValidationTrust([root], [Read("issuer.der"), root],
                                [Read("root-crl.der")]);
byte[] leaf = Read("card.der");
byte[] response = Read("card-ocsp-good.der");
var result = Validation.ValidateCardCertificate(
    leaf, trust, at, CardProfile.TwicNexgen, CardKey.CardAuthentication,
    ocsp: response, maxResponses: 1);
if (!result.Validation.RevocationChecked)
    throw new InvalidOperationException("Incomplete revocation evidence.");
```

## Bound the response and signer search

The example uses a single response and the issuer's signing key. Set
`maxCertificates` for delegated responder candidates when required. Keep
the trust inputs and response stable through the call.

A supplied response participates in validation even if the trust inputs also
contain a CRL for the leaf. Replace the response with
`card-ocsp-revoked.der` to exercise rejection. A revoked result raises
`ValidationException` with status `HostConstants.Revoked`. Keep the same
[evidence policy](/dotnet/x509-revocation/) for both runs.

## Write a request and handle a temporary failure

The first program used a saved, signed response. Run this second
program on its own to see what happens when the responder cannot
answer. It creates an unsigned request for certificate serial 7 and
reads a five-byte reply containing only the protocol status.

The repeated bytes stand in for two SHA-256 hashes. For a real request,
hash the complete DER issuer name from the certificate being checked.
Then hash the issuer's public key bits, excluding the BIT STRING tag,
length and unused-bit count. Use the same hash algorithm for both.
Pass the certificate serial as positive DER INTEGER contents, keeping
any leading zero required to preserve the sign.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] issuerNameHash = new byte[32];
byte[] issuerKeyHash = new byte[32];
Array.Fill(issuerNameHash, (byte)0x11);
Array.Fill(issuerKeyHash, (byte)0x22);
byte[] serial = [0x07];
byte[] encoded = Convert.FromHexString("30030A0103");
var limits = new ParseLimits(256, 256, 128, 16, 10_000);

byte[] request = X509.WriteOcspRequest(DigestAlgorithm.Sha256, issuerNameHash, issuerKeyHash, serial);
if (request.Length != 96)
    throw new InvalidOperationException("Unexpected request size.");

var reply = X509.ReadOcspResponse(encoded, limits, maxResponses: 1);
if (reply.Code != X509OcspResponseCode.TryLater || reply.ProducedAt != null)
    throw new InvalidOperationException("Expected a temporary failure.");

try
{
    X509.ReadOcspResponse(encoded.AsSpan(0, encoded.Length - 1), limits, maxResponses: 1);
    throw new InvalidOperationException("Accepted a truncated response.");
}
catch (ArgumentException)
{
    // The response status byte is missing.
}

Console.WriteLine($"OCSP: {request.Length} request bytes, try later");
```

The program prints `OCSP: 96 request bytes, try later`. To reuse a
buffer, call `X509.TryWriteOcspRequest`. If it returns `false`, the
length output tells you how many bytes to provide. This request omits
the nonce. If your protocol uses one, supply 32 to 128 fresh random
bytes and check that the authenticated reply echoes them.

`TryLater` says the responder could not answer. Leave the certificate's
status unresolved. Even `Successful` only tells you that a response body
is present. Keep its bytes unchanged while using the borrowed fields.
Check the signature, responder authorization, certificate identifier
and freshness before relying on the result. The validation example
above shows how to supply the evidence for a card certificate.
