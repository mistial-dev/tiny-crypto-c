<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Protect a PIV command and verify the response in .NET

A PIV reader and a card keep matching counters and authentication state.
Use one `PivSmSession` for the conversation. After you protect a command,
the session accepts one authenticated response before the next command.
Your application handles the transport and the APDU framing.

## Establish the card’s identity

Choose the suite agreed with the card. CS2 uses P-256, a 65-byte public
key and a 16-byte card nonce. CS7 uses P-384, a 97-byte public key and
a 24-byte card nonce. Both use an eight-byte host identifier.

Call `Begin` with the suite, host identifier and public key destination.
Omit the entropy argument so the operating system supplies fresh randomness.
Send the host identifier and the returned public key bytes in the key
establishment request. The session enters `Establishing`.

Before `Finish`, [validate the card verifiable certificate](/dotnet/piv-cvc/)
(CVC) and its signer under your trust policy. Pass the public key from
that validation as `authenticatedKey`. Use the original encoded CVC, nonce,
confirmation cryptogram and control byte from the response. If the card
proves it derived the same keys, `Finish` moves the session to `Ready`.
`PeerMatches` checks whether an existing session was bound to those exact
certificate bytes.

## Replay a synthetic CS2 exchange

Run this [console program](/dotnet/examples/) with the full native build
from the source checkout. Its ten input lines are the public P-256 test
vector in `tests/vectors/piv/synthetic/sm/p256.txt`. The test pins the
card key from the first line and uses a fixed scalar to reproduce the
recorded exchange. **Use this entropy callback only for the synthetic test.**

The program changes one confirmation byte and checks that the failed
handshake ends. It then replays the original exchange. The first command
has an empty body. The next carries five bytes and returns the text
`PIV response`.

```csharp
using System;
using System.IO;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

static int SyntheticScalar(Span<byte> output)
{
    output.Clear();
    output[^1] = 1;
    return output.Length;
}

string[] lines = File.ReadAllLines("tests/vectors/piv/synthetic/sm/p256.txt");
if (lines.Length != 10)
    throw new InvalidDataException("Expected ten fields in the synthetic transcript.");
byte[][] fields = Array.ConvertAll(lines, line => Convert.FromHexString(line));
byte[] pinnedKey = fields[0], certificate = fields[1], nonce = fields[2], proof = fields[3];
byte[] hostId = new byte[8];
byte[] hostKey = new byte[65];
using var session = new PivSmSession();

void BeginTest()
{
    int count = session.Begin(PivSmSuite.Cs2, hostId, hostKey, SyntheticScalar);
    if (count != 65 || hostKey[0] != 4 || !hostKey.AsSpan().SequenceEqual(pinnedKey) ||
        session.State != PivSmState.Establishing)
        throw new CryptographicException("Unexpected synthetic host key.");
}

BeginTest();
session.Clear();
if (session.State != PivSmState.Idle)
    throw new InvalidOperationException("Cancelled handshake still active.");

BeginTest();
byte[] altered = (byte[])proof.Clone();
altered[0] ^= 1;
try
{
    session.Finish(certificate, nonce, altered, 0, pinnedKey);
    throw new InvalidOperationException("Changed confirmation accepted.");
}
catch (AuthenticationTagMismatchException)
{
    if (session.State != PivSmState.Idle)
        throw new InvalidOperationException("Failed handshake retained its state.");
}

BeginTest();
session.Finish(certificate, nonce, proof, 0, pinnedKey);
if (session.State != PivSmState.Ready || !session.PeerMatches(certificate))
    throw new CryptographicException("Unexpected peer.");

byte[] tag = new byte[PivSmSession.TagLengthInBytes];
byte[] status = [0x99, 0x02, 0x90, 0x00];
byte[] firstHeader = Convert.FromHexString("0C200080800000000000000000000000");
if (session.Protect([], firstHeader, [], [], tag) != 0 ||
    !tag.AsSpan().SequenceEqual(fields[4]) || session.State != PivSmState.Pending)
    throw new CryptographicException("Unexpected first command.");
if (session.Unprotect([], [], status, fields[5], []) != 0)
    throw new CryptographicException("Unexpected first response.");

byte[] message = [0x5c, 0x03, 0x5f, 0xc1, 0x02];
byte[] prefix = Convert.FromHexString("0CCB3FFF800000000000000000000000871101");
byte[] suffix = [0x97, 0x01, 0x00];
byte[] ciphertext = new byte[PivSmSession.GetCiphertextSize(message.Length)];
int written = session.Protect(message, prefix, suffix, ciphertext, tag);
if (!ciphertext.AsSpan(0, written).SequenceEqual(fields[6]) || !tag.AsSpan().SequenceEqual(fields[7]))
    throw new CryptographicException("Unexpected second command.");

byte[] response = fields[8], responseTag = fields[9];
byte[] clear = new byte[response.Length];
try
{
    int count = session.Unprotect(response, [0x87, 0x11, 0x01], status, responseTag, clear);
    if (!clear.AsSpan(0, count).SequenceEqual("PIV response"u8) || session.State != PivSmState.Ready)
        throw new CryptographicException("Unexpected response.");
    Console.WriteLine(System.Text.Encoding.ASCII.GetString(clear, 0, count));
}
finally
{
    CryptographicOperations.ZeroMemory(clear);
    session.Clear();
}
```

## Identify the bytes covered by the tag

Both calls authenticate `prefix || ciphertext || suffix` in that order.
Pass the ciphertext separately. The library includes it once between
the two framing spans. The eight-byte tag travels separately too.

- In the empty command, the prefix is the padded command header.
  Both the ciphertext and the suffix are empty. This exchange advances
  the session, so skipping it changes the next command’s tag.
- In the second command, the prefix contains the padded command header
  followed by `87 11 01`. The length `11` in hex counts one padding
  indicator and 16 ciphertext bytes. The suffix `97 01 00` carries the
  expected response length.
- In the second response, `87 11 01` precedes the ciphertext and
  `99 02 90 00` follows it. Check the authenticated status before acting
  on the response. Use the actual bytes from each packet.

## Handle failures and release keys

Keep writable buffers separate from each other and from every input.
For a nonempty command, `GetCiphertextSize` includes padding, even when
the input fills a block. Reserve the response ciphertext length for
plaintext and use only the count returned by `Unprotect`.

A short destination raises `ArgumentException`. If the session is still
`Pending`, retry that same response locally with enough space. A bad tag
raises `AuthenticationTagMismatchException` and clears the session. A
second command while one is pending raises `InvalidOperationException`.

If the card leaves or delivery is uncertain, call `Clear` and start a
fresh handshake. The `using` declaration wipes and releases the session
on every exit, including exceptions.
