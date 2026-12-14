<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check the PIV secure messaging certificate in .NET

The card sends its public key in a card verifiable certificate (CVC), a
binary object tagged `7F21`. Before using that key, check who signed the
certificate and which card it names.

`PivCvc.Read` lets you inspect the fields. `Validation.ValidatePivCvc`
checks the content signer's X.509 certificate against your trust anchors,
then verifies the signatures and public keys in the CVC chain. Pass the
card UUID from a separately authenticated [CHUID](/dotnet/piv-card/) to
require a match. An empty UUID skips this check. Copying the UUID from
the CVC into that argument would compare the card's claim with itself.

## Verify a test card

Run this [console program](/dotnet/examples/) from the source checkout.
The fixture contains a direct signature, so the issuer on the card
certificate identifies the content signer. The test uses a fixed UTC
time, a known UUID and a P-384 public key for cipher suite CS7.

The first check stops because the fixture lacks a revocation list.
The example then selects `WhenAvailable` to show how incomplete evidence
appears in the signer's report. Use the default `Required` policy with current
[revocation lists](/dotnet/x509-revocation/) for a live trust decision.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

const string folder = "tests/vectors/piv/vci_trust_anchors/card-2-direct/";
byte[] card = File.ReadAllBytes(folder + "secure-messaging-cvc-7f21.bin");
byte[] signer = File.ReadAllBytes(folder + "content-signing-certificate.der");
byte[] issuer = File.ReadAllBytes("tests/vectors/x509/ocsp/sd33/card04_issuer.der");
byte[] expected = Convert.FromHexString("44BE53852E86434DB45EB3E09FCC0DCA");
var trust = new ValidationTrust([issuer]);
var at = new DateTimeOffset(2026, 9, 29, 18, 0, 0, TimeSpan.Zero);

var fields = PivCvc.Read(card);
Console.WriteLine($"Claimed card ID: {Convert.ToHexString(fields.Subject)}");
try
{
    Validation.ValidatePivCvc(card, signer, EcCurve.P384, trust, at,
        CardProfile.Piv, out _, expectedUuid: expected);
    throw new InvalidOperationException("Expected missing revocation evidence.");
}
catch (ValidationException error) when (error.Status == HostConstants.Unavailable)
{
    Console.WriteLine("Missing revocation evidence in this fixture.");
}

// Exercise the signatures with the test data available.
const RevocationPolicy policy = RevocationPolicy.WhenAvailable;
try
{
    var report = Validation.ValidateContentSigner(signer, trust, at,
        CardProfile.Piv, revocation: policy);
    Console.WriteLine($"Revocation checked: {report.RevocationChecked}");

    var verified = Validation.ValidatePivCvc(card, signer, EcCurve.P384,
        trust, at, CardProfile.Piv, out nuint remaining,
        expectedUuid: expected, revocation: policy);
    Console.WriteLine($"Verified card ID: {Convert.ToHexString(verified.Subject)}");
    Console.WriteLine($"Verified {verified.KeyBits}-bit key, {remaining} work units left.");

    var limits = new ParseLimits(8192, 8192, 4096, 32, report.RemainingWork);
    if (!PivCvc.TryVerifyChain(card, signer, EcCurve.P384, limits, out var chain,
        out _, expectedUuid: expected) || !verified.PublicKey.SequenceEqual(chain.PublicKey))
        throw new InvalidOperationException("The two checks disagree about the card key.");
}
catch (ValidationException error)
{
    Console.Error.WriteLine($"Certificate rejected with status {error.Status}.");
    Environment.ExitCode = 1;
}
```

The claimed and verified card IDs should both read
`44BE53852E86434DB45EB3E09FCC0DCA`. The program reports a 384-bit key
and `Revocation checked: False`. Change one byte in `expected` and run it again. The signer
still passes, but the card identifier check rejects the certificate.

## Reuse a validated signer

The example compares two approaches. `ValidatePivCvc` performs the
signer and card checks together. `ValidateContentSigner` returns the
signer's trust anchor index, revocation coverage and remaining budget. When
you already have a valid signer for the same policy and time, use
`PivCvc.TryVerifyChain` with that signer's exact DER bytes and a
`ParseLimits` budget. It returns `false` with an empty result for a
mismatch. Exceeding the budget raises `OverflowException`.

For a chain with an intermediate, pass that complete `7F21` object as
`intermediate`. Select `EcCurve.P256` for CS2 or `EcCurve.P384` for CS7
from the negotiated suite. Keep the card buffer unchanged while using
the returned fields. The next step in secure messaging is key confirmation,
which checks that the peer can derive the session keys.
