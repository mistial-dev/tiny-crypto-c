<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read an EAC card verifiable certificate in .NET

An Extended Access Control (EAC) certificate names two parties. The issuer
signs the certificate. The holder owns the public key inside it. To check
the length of an RSA signature, you need the issuer's modulus, even when
the holder also uses RSA.

This example reads a 102-byte card verifiable certificate (CVC). Its
two-byte toy modulus makes the width check easy to see. The example
reuses the same toy key in a standalone issuer template. In an actual
chain, use the issuer key from the parent certificate.

## Inspect the body and its extensions

`EacCvc.Read` takes the complete certificate, starting with tag `7F21`.
`SignedData` keeps the original body, including its `7F4E` tag and length.
Keep the backing array unchanged while using any of these views.

```csharp
using System;
using System.Text;
using OpenPhysical.TinyCryptoNet;

byte[] encoded = Convert.FromHexString(
    "7F21637F4E5B5F2901004207444530303030317F4913060A04007F000702020201018102" +
    "0CA18201115F2007444530303030327F4C0E060904007F0007030102015301005F250602" +
    "04000202095F24060209000100016509730706022A0380012A5F37027878");
byte[] key = Convert.FromHexString(
    "7F4913060A04007F0007020202010181020CA1820111");
var limits = new ParseLimits(256, 256, 64, 8, Work: 0);

var certificate = EacCvc.Read(encoded, limits);
if (!certificate.Issuer.SequenceEqual("DE00001"u8) ||
    !certificate.Holder.SequenceEqual("DE00002"u8) ||
    certificate.Role != EacRole.Terminal ||
    certificate.Effective != new DateOnly(2024, 2, 29) ||
    certificate.Expiration != new DateOnly(2029, 1, 1) ||
    certificate.SignedData.Length != 94 || certificate.Signature.Length != 2)
    throw new InvalidOperationException("Unexpected certificate fields.");

var issuer = EacCvcPublicKey.Read(key, limits);
certificate.CheckEncoding(issuer);

var extensions = EacCvcExtensions.Read(certificate.Extensions, limits);
if (extensions.Count != 1)
    throw new InvalidOperationException("Expected one extension.");
foreach (var extension in extensions)
{
    if (!extension.Oid.SequenceEqual(Convert.FromHexString("2A03")) ||
        !extension.Fields.SequenceEqual(Convert.FromHexString("80012A")))
        throw new InvalidOperationException("Unexpected extension.");
}

try
{
    EacCvc.Read(encoded.AsSpan(0, encoded.Length - 1), limits);
    throw new InvalidOperationException("Accepted a truncated certificate.");
}
catch (ArgumentException)
{
    // The outer length promises one more byte.
}

try
{
    EacCvcExtensions.Read(certificate.Extensions, limits with { MaxElements = 2 });
    throw new InvalidOperationException("Exceeded the element budget.");
}
catch (OverflowException)
{
    // The template, identifier and field each consume an element.
}

string holder = Encoding.ASCII.GetString(certificate.Holder);
Console.WriteLine($"EAC: {holder}, {certificate.SignedData.Length} signed bytes, {extensions.Count} extension");
```

The extension reader returns the identifier's contents (`2A 03`) separately
from the fields. In `80 01 2A`, tag `80` introduces a one-byte value,
`2A`. The identifier tells your application how to interpret that value.
An absent extension container yields an empty collection.

## Interpret the result

The two placeholder signature bytes pass `CheckEncoding` because their
length matches the issuer modulus. Changing either byte preserves that
length. To authenticate the body, verify the signature over
`certificate.SignedData` with the issuer's public key. Evaluate the trust
chain, dates and authorizations before relying on the holder's rights.

For an EC subject, the point width depends on the field prime. If the
certificate omits its domain parameters, pass the inherited prime as
the second argument to `CheckEncoding`. An ECDSA signature uses two
integers sized from the issuer's group order. Checking these widths
leaves curve membership and signature verification to the application.
