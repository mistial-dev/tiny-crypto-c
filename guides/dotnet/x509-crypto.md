<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify an X.509 certificate signature in .NET

`X509.VerifySignature` uses a candidate issuer's public key to verify the
signature over the exact bytes of `TBSCertificate`. This is the part that
contains the subject, public key, validity dates and extensions.
Supply both complete DER certificates as `ReadOnlySpan<byte>`. Keep the
bytes unchanged for the duration of the call.

## Verify the issuer key and change one signature byte

Use the [.NET console project](/dotnet/examples/) with the full native build.
Run from the repository root to load the synthetic RSA certificates. The
first call checks the original signature. The second flips the low bit of
the final signature byte, leaving the signed content intact.

```csharp
using System;
using System.IO;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

string directory = Path.Combine("tests", "vectors", "twic", "synthetic", "nexgen");
byte[] certificate = File.ReadAllBytes(Path.Combine(directory, "card.der"));
byte[] issuer = File.ReadAllBytes(Path.Combine(directory, "issuer.der"));
var limits = new ParseLimits(MaxInput: 4096, MaxValue: 4096,
    MaxElements: 1024, MaxDepth: 16, Work: 2_000_000);

if (!X509.VerifySignature(certificate, issuer, limits, out nuint remaining))
    throw new CryptographicException("Original signature rejected.");
Console.WriteLine($"Verified signature with {remaining} work units left.");

certificate[^1] ^= 1;
if (X509.VerifySignature(certificate, issuer, limits, out _))
    throw new CryptographicException("Changed signature accepted.");
Console.WriteLine("Changed signature rejected.");
```

## Set parsing and work limits

`MaxInput` and `MaxValue` bound encoded input and individual value lengths
in bytes. `MaxElements` and `MaxDepth` bound element count and nesting.
The host adapter supports up to 32 levels. Work covers input processing
and signature verification. The example uses the same initial allowance
for two independent checks. For a shared budget, pass
`limits with { Work = remaining }` to the next call.

A malformed certificate or a signature mismatch returns `false`.
`OverflowException` means a limit prevented verification.
`NotSupportedException` means the native build lacks a required operation
or algorithm. Require an explicit `true` before treating the signature as
verified.

## Decide whether to trust the certificate

A successful result shows that the signature matches the supplied key.
To validate a credential, configure [trusted anchors](/dotnet/x509-trust-anchors/),
a validation time, the required key usage and [revocation evidence](/dotnet/x509-revocation/).
Use [`Validation.ValidateCertificate`](/dotnet/x509-path/) to check the path.
