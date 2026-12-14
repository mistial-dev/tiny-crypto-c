<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check X.509 names and validity dates in .NET

Suppose an issuer can certify DNS names below `test.org`. Does that
include `www.test.org`? What about `test.org` itself? With the subtree
`.test.org`, the leading dot requires a label to its left. The first
name qualifies and the second falls outside the subtree.

## Choose the inputs for each check

A certificate can carry names in different forms. Here are the inputs
you need for three common questions.

* **Are two directory names equivalent?** Pass two complete DER Names.
  The example compares common names (CNs) `A` and `a`. To check a
  directory subtree, put the longer name first and the prefix second.
* **Does a DNS name fall inside a subtree?** Pass a single GeneralName
  including its tag (`82` for DNS) and length, then a GeneralSubtree
  including its SEQUENCE header. The bytes for the hostname alone
  omit the name type.
* **Does the issuer permit this name or certificate?** Supply the
  issuer's complete NameConstraints value, taken from inside the
  extension's OCTET STRING. A DNS restriction applies to DNS names.
  A separate directory restriction can exclude the subject itself.

## Check the last valid second

Run this [console program](/dotnet/examples/) from the repository root
with the full library. It reads a synthetic certificate and applies the
two restrictions separately. Its validity ends at midnight UTC on
January 1, 2028. The final instant still counts.

```csharp
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

static byte[] Hex(string value) => Convert.FromHexString(value);
var limits = new ParseLimits(MaxInput: 4096, MaxValue: 4096, MaxElements: 1024,
    MaxDepth: 16, Work: 2_000_000);

var upper = Hex("300C310A300806035504030C0141");
var lower = Hex("300C310A300806035504030C0161");
var longer = Hex("3018310A300806035504030C0141310A300806035504030C0142");
if (!X509.NamesEqual(upper, lower, limits, out _) ||
    !X509.IsNameWithin(longer, upper, limits, out _))
    throw new InvalidOperationException("Expected CN=A to match CN=a and prefix the longer name.");

var host = Hex("820C7777772E746573742E6F7267");
var domain = Hex("8208746573742E6F7267");
var subtree = Hex("300B82092E746573742E6F7267");
var permitted = Hex("300FA00D300B82092E746573742E6F7267");
if (!X509.IsGeneralNameWithin(host, subtree, limits, out _) ||
    X509.IsGeneralNameWithin(domain, subtree, limits, out _) ||
    !X509.IsGeneralNamePermitted(host, permitted, limits, out _))
    throw new InvalidOperationException("Only the subdomain should match.");

var card = File.ReadAllBytes("tests/vectors/twic/synthetic/nexgen/card.der");
var excluded = Hex("3028A1263024A4223020311E301C06035504030C15" +
    "53796E746865746963204E455847454E2063617264");
if (!X509.IsCertificatePermitted(card, permitted, limits, out _) ||
    X509.IsCertificatePermitted(card, excluded, limits, out _))
    throw new InvalidOperationException("Expected the subject exclusion to block this certificate.");

var last = new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero);
var after = last.AddSeconds(1);
long seconds = X509.ToUnixSeconds(last);
if (X509.CompareTime(last, after) != -1 || seconds != 1830297600 ||
    !X509.IsValidAt(card, last, limits, out _) ||
    X509.IsValidAt(card, after, limits, out _))
    throw new InvalidOperationException("Unexpected validity boundary.");

Console.WriteLine($"CN match, DNS permitted, valid through {seconds}");
```

## Interpret the result

Each call starts with its own work budget. To share one budget across
calls, capture `out nuint remaining` and pass `limits with { Work = remaining }`
to the next call. Name matching reserves space for 256 Unicode scalars
per string and 32 attributes per relative distinguished name. Adjust
`scalarCapacity` and `attributeCapacity` for larger inputs.

A completed check returns `false` for a mismatch or a date outside the
interval. Malformed DER and fractional seconds raise `ArgumentException`.
A depleted budget raises `OverflowException`. The time methods convert
the supplied offset to UTC before comparing whole seconds.

These checks answer individual questions about the certificate.
For a trust decision, [validate the certificate chain](/dotnet/x509/).
See [X.509 extensions](/dotnet/x509-extensions/) for extracting the
encoded names and constraints.
