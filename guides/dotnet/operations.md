<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Choose a Tiny-Crypto operation in .NET

[OpenPhysical.TinyCryptoNet](/dotnet/) reads binary inputs as
`ReadOnlySpan<byte>` and writes to caller-owned `Span<byte>` buffers.
Run each example independently as `Program.cs` in the
[full .NET example project](/dotnet/examples/). The examples throw if a
check fails. For a smaller native build, check the selected operation and
direction before accepting work. An unavailable primitive can raise
`NotSupportedException`.

Use `HostConstants` for status values exposed by the managed exceptions,
such as `HostConstants.Revoked`. `NativeConstants` lists the corresponding
C library constants. The native and host result codes have different
numeric values.

## Encrypt a record and authenticate its header

Authenticated encryption with associated data (AEAD) protects a message
and checks a header that stays readable. Use `Aead.Seal` for an entire packet.
For a message arriving in chunks,
`GcmSealer` encrypts in place. Append all associated data before the first
`Update`. On receipt, `Aead.TryOpen` checks the complete packet. A mismatch
clears the affected output and returns `false`. Keep it private until success.

This example uses a fresh AES key for one record. With a persistent key,
allocate a unique nonce per message and keep a fixed tag size for that key.
Send the nonce and the 16-byte tag alongside the ciphertext. The clear
header must reach the recipient byte for byte.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(16);
byte[] nonce = RandomNumberGenerator.GetBytes(12);
ReadOnlySpan<byte> header = "record/1"u8;
byte[] packet = "payload"u8.ToArray();
byte[] tag = new byte[16];
Span<byte> clear = new byte[7];
try
{
    if (!GcmSealer.IsAvailable(key.Length) || !Aead.CanOpen(AeadMode.Gcm, key.Length))
        throw new NotSupportedException("Enable streaming GCM and GCM open.");

    using var writer = new GcmSealer(key, nonce);
    writer.AppendAssociatedData(header);
    writer.Update(packet.AsSpan(0, 3));
    writer.Update(packet.AsSpan(3));
    if (!writer.TryFinish(tag, out int size) || size != tag.Length)
        throw new CryptographicException("Wrong tag size.");

    if (!Aead.TryOpen(AeadMode.Gcm, key, nonce, header, packet, tag, clear) ||
        !clear.SequenceEqual("payload"u8))
        throw new CryptographicException("Packet rejected.");
    tag[0] ^= 1;
    if (Aead.TryOpen(AeadMode.Gcm, key, nonce, header, packet, tag, clear))
        throw new CryptographicException("Changed tag accepted.");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
    CryptographicOperations.ZeroMemory(clear);
    CryptographicOperations.ZeroMemory(packet);
}
```

`GcmSealer.Finish` writes the tag and consumes the instance. `TryFinish`
allows a retry with a larger destination. `Aead.CanSeal` and `CanOpen`
take the `AeadMode` and key size in bytes. GCM, CCM and EAX write one
ciphertext byte per plaintext byte. [C12.22 EAX-prime](/ffi/#authenticated-encryption)
uses the clear header as its nonce, empty associated data and a four-byte
tag with `shortTag: true`.

### Preserve component boundaries with AES-SIV

`AesSiv.CanSeal` and `CanOpen` take the combined size of both key halves
(32, 48 or 64 bytes). Pass up to `AesSiv.MaxAssociatedData` ordered
components. Each empty component counts. The example checks that swapping
two components invalidates the tag.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(32);
ReadOnlyMemory<byte>[] fields = ["item"u8.ToArray(), "v1"u8.ToArray()];
byte[] tag = new byte[AesSiv.TagSize];
byte[] encrypted = new byte[4];
Span<byte> clear = new byte[4];
try
{
    AesSiv.Seal(key, fields, "data"u8, encrypted, tag);
    if (!AesSiv.TryOpen(key, fields, encrypted, tag, clear) ||
        !clear.SequenceEqual("data"u8))
        throw new CryptographicException("SIV round trip failed.");
    Array.Reverse(fields);
    if (AesSiv.TryOpen(key, fields, encrypted, tag, clear))
        throw new CryptographicException("Changed component order accepted.");
}
finally
{
    CryptographicOperations.ZeroMemory(clear);
    CryptographicOperations.ZeroMemory(key);
}
```

[AES-SIV](/ffi/#aes-siv) is deterministic for the same inputs. For a
nonce-based protocol, include the nonce as the last component. For key
storage, use [AES-KW or KWP](/dotnet/aes-kw/). `KeyWrap.CanWrap` and
`CanUnwrap` select the direction and KEK width. `GetWrappedSize` and
`GetUnwrappedCapacity` size the destinations for `Wrap` and `TryUnwrap`
under the selected `KeyWrapMode`. Read only the returned count on success.

## Authenticate a message without encrypting it

`Mac.GetGenerationSize` and `GetVerificationSize` return the full tag
length for a `MacAlgorithm`. A zero means the build omits that
operation for the selected algorithm.
For one span, use `Mac.Compute`. For chunks, `IncrementalMac.GetSize`
checks streaming support. Verify the message and its tag with `Mac.Verify`.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

const MacAlgorithm algorithm = MacAlgorithm.HmacSha256;
byte[] key = RandomNumberGenerator.GetBytes(32);
try
{
    using var writer = new IncrementalMac(algorithm, key);
    writer.AppendData("part "u8);
    writer.AppendData("one"u8);
    byte[] tag = new byte[writer.TagLengthInBytes];
    int size = writer.Finish(tag);
    if (size != 32 || !Mac.Verify(algorithm, key, "part one"u8, tag) ||
        Mac.Verify(algorithm, key, "part two"u8, tag))
        throw new CryptographicException("HMAC check failed.");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
}
```

- For CMAC, use the same streaming calls. Only protocols that chain messages
  need `SetIv`. Supply the trusted chaining value before the first nonempty
  chunk. A short tag destination leaves `TryFinish` available for retry.
- For KMAC256, check `Kmac256.IsAvailable` per `MacOperation`. Pass the same
  customization bytes to `Compute` and `Verify`. With `IncrementalKmac256`,
  supply customization at construction, call `AppendData` for each segment
  and `Finish` with the exact requested tag length.
- For existing ISO 9797-1 systems, use `Iso9797.IsAvailable` with the
  operation, `Iso9797Algorithm`, `Iso9797Padding` and key length. Use
  `Compute` and `Verify` for one message or the matching `IncrementalMac`
  constructor for a stream. With padding disabled, provide a nonempty
  whole number of eight-byte blocks.

See [MAC tag lengths and verification policy](/ffi/#message-authentication-codes).

## Hash bytes or check a link checksum

`Digest.GetSize` sizes a destination for `Digest.Compute`. For multiple
chunks, check `IncrementalDigest.GetSize` for the selected `DigestAlgorithm`
and use [the streaming SHA-256 example](/dotnet/examples/).
For keyed or variable-length BLAKE2, call `IncrementalDigest.IsSupported`
with the `Blake2Algorithm`, then supply the digest length and optional key
at construction.

Each `AppendData` extends the same message. Use `HashLengthInBytes` for
the final buffer. `Finish` consumes the stream. A short buffer makes
`TryFinish` return `false` with zero bytes written. Use `using` to
`Dispose` unfinished streams. See [MD5 for existing formats](/dotnet/md5/)
and [CRC registers](/dotnet/crc/) for `Crc.Update16` and `Crc.Update32`.

## Derive keys with bounded work

For a password, `Pbkdf2.GetSize` reports the digest width. Each output
block costs one full iteration count. Set a local `maxHmacCalls` limit
before processing request parameters. A budget failure raises
`OverflowException` and preserves the output. This small test uses two
iterations to verify the boundary. Choose a deployment cost under your
password policy.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = new byte[33];
try
{
    const DigestAlgorithm hash = DigestAlgorithm.Sha256;
    try
    {
        Pbkdf2.Derive(hash, "sample"u8, "salt"u8, 2, 3, key);
        throw new InvalidOperationException("Expected the work limit.");
    }
    catch (OverflowException)
    {
        // Two SHA-256 blocks at two iterations cost four HMAC calls.
    }
    Pbkdf2.Derive(hash, "sample"u8, "salt"u8, 2, 4, key);
    byte[] expected = Rfc2898DeriveBytes.Pbkdf2(
        "sample"u8, "salt"u8, 2, HashAlgorithmName.SHA256, key.Length);
    if (!CryptographicOperations.FixedTimeEquals(key, expected))
        throw new CryptographicException("PBKDF2 mismatch.");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
}
```

For key material, select the derivation specified by the protocol.

- [HKDF](/dotnet/hkdf/) uses `Hkdf.GetSize` per `HkdfOperation`. Use
  `Derive` or retain the output of `Extract` for separate `Expand` calls.
- [AN10922](/dotnet/an10922/) uses `An10922.GetSize` with the chosen
  `An10922Algorithm` before `Diversify`. Preserve the exact input field order.
- [Single-step derivation](/ffi/#key-derivation) uses `Sskdf.GetSize` and
  `Sskdf.Derive` with a shared secret and the protocol's encoded FixedInfo.
  Use a nonempty destination separate from both inputs.

### Put the counter before the fixed input

`Kbkdf.IsAvailable` checks the MAC and `KbkdfMode`. Use
`GetFixedInputSize` for the label and context lengths. `WriteFixedInput`
encodes the requested output length in bits from the byte count you supply.
Here the first counter block is sufficient for a 32-byte result.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] key = RandomNumberGenerator.GetBytes(32);
byte[] output = new byte[32];
try
{
    ReadOnlySpan<byte> label = "session"u8;
    ReadOnlySpan<byte> context = "channel/1"u8;
    byte[] input = new byte[Kbkdf.GetFixedInputSize(label.Length, context.Length)];
    int size = Kbkdf.WriteFixedInput(label, context, output.Length, input);
    Kbkdf.DeriveCounter(MacAlgorithm.HmacSha256, key, [], input.AsSpan(0, size), output);

    byte[] block = new byte[size + 4];
    block[3] = 1;
    input.CopyTo(block, 4);
    byte[] expected = HMACSHA256.HashData(key, block);
    try
    {
        if (!CryptographicOperations.FixedTimeEquals(output, expected))
            throw new CryptographicException("Counter-mode mismatch.");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(expected);
    }
}
finally
{
    CryptographicOperations.ZeroMemory(output);
    CryptographicOperations.ZeroMemory(key);
}
```

`DeriveCounter` separates the bytes before and after the counter.
For `DeriveFeedback`, also supply the initial value. For `DerivePipeline`,
supply the fixed input directly. Match `KbkdfCounterWidth` and
`KbkdfCounterLocation` to the protocol. Keep all inputs disjoint from the
output span.

## Process a protocol-defined cipher stream

For raw block modes, check `Cipher.IsAvailable` with the `BlockCipherMode`,
`CipherDirection` and key size. Call `SetIv` before the first update in
a mode requiring an initialization vector (IV). This AES-CTR test uses a
published test key and initial
counter from NIST SP 800-38A F.5.1. It checks that a split inside a block
retains unused keystream bytes.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

byte[] key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
byte[] counter = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF");
byte[] data = Convert.FromHexString("6BC1BEE22E409F96E93D7E117393172A");
using var cipher = new Cipher(BlockCipherMode.AesCtr, CipherDirection.Encrypt, key);
cipher.SetIv(counter);
cipher.Update(data.AsSpan(0, 3));
cipher.Update(data.AsSpan(3));
if (Convert.ToHexString(data) != "874D6191B620E3261BEF6864990DB6CE")
    throw new InvalidOperationException("AES-CTR vector mismatch.");
```

`Update` transforms bytes in place. Supply complete blocks for CBC or
ECB. For existing DES CFB1 protocols, `UpdateBits` takes a bit count.
[Block cipher modes](/ffi/#block-cipher-modes) require the protocol to
supply framing and authentication.

For [ChaCha20 or Salsa20](/ffi/#chacha20-and-salsa2020), check
`StreamCipher.IsAvailable` with the `StreamCipherAlgorithm`. Construct
`StreamCipher` with a 32-byte key, unique nonce and initial block counter.
ChaCha20 uses a 12-byte nonce and a 32-bit counter. Salsa20 uses eight bytes
and a 64-bit counter. An `Update` past the final block raises
`InvalidOperationException` and leaves the data and stream unchanged.

## Decode compressed records

Use [Gzip.Decode](/dotnet/gzip/) with complete members, a separate output
span and a `nuint` work balance passed by reference. Read only the returned
byte count. `OverflowException` means the work allowance or output capacity
ran out. The same limits cover every member in the input.

## Encode a field or read an asymmetric key

Use [TLV encoding](/dotnet/tlv/) for one element. Pass a complete tag to
`Tlv.GetEncodedSize`, then the same `TlvProfile`, tag and raw value to
`Tlv.Encode`. A short destination raises `OverflowException`.

[DER readers](/dotnet/der/) borrow their input. Keep its backing storage
stable while using the result. Invalid encodings raise `ArgumentException`.

- For signed integers, `Der.ReadInteger` returns a `DerInteger` with the
  original sign bytes. `ReadPositiveInteger` extracts a magnitude.
  `ReadUInt32` takes a complete encoding. `ValidateIntegerContents`
  and `ReadUInt32Contents` take just the value.
- For identifiers and containers, use `ReadOid` or `ValidateOidContents`,
  `ReadSequence`, `ReadSet`, `ReadBoolean` and `ValidateNull`.
  `ReadBitString` returns a `DerBitString` with its unused-bit count.
- `ReadAlgorithmIdentifier` exposes the OID and parameters in a
  `DerAlgorithmIdentifier`. `ReadSubjectPublicKey` returns a
  `DerSubjectPublicKey` with the algorithm and key bytes.
  `ReadPrivateKeyInfo` returns a `DerPrivateKeyInfo`. Clear owned private
  key buffers after the last borrowed span goes out of use.
- `ReadRsaPublic` and `ReadRsaPrivate` expose unsigned components as
  `DerRsaPublicKey` and `DerRsaPrivateKey`. `ReadEcdsaSignature` returns a
  `DerEcdsaSignature` with separate unsigned magnitudes.

### Verify a precomputed digest

For [RSA signatures](/dotnet/rsa/), pass the public modulus, exponent,
digest and signature to `Rsa.VerifyV15Digest` or `Rsa.VerifyPssDigest`.
PSS also requires the MGF1 hash and salt length. For [ECDSA](/dotnet/ec/),
pass the `EcCurve`, uncompressed public key, digest and fixed-width
`r || s` to `Ecdsa.VerifyDigest`. A rejected signature returns `false`.
Authenticate the source of the public key separately.

For full points, call `EcPoint.GetSize` and `GetWork` for the chosen
`EcPointOperation`. `TryAdd` and `TryMultiply` deduct work by reference.
Only success writes the point. A depleted budget raises `OverflowException`.

## Authenticate a signed document

1. Bound input bytes, value bytes, element count, depth and work with
   `ParseLimits`. Use `CmsSignedData.Read` for the envelope.
   `CmsSigners.Read` accepts a signer limit. Iterate the result with
   `foreach` or use `Count` and the indexer. For manual iteration, call
   `GetEnumerator` and read `CmsSigners.Enumerator.Current` only after
   `MoveNext` returns `true`. For an individual encoding,
   use `CmsSignerInfo.Read`. Check the selected digest against the declared
   set with `CheckDigestAlgorithm`.
1. Read attributes with `CmsSignedAttributes.Read`. Select
   `CmsAttributeEncoding`, `CmsAttributeOids` and `CmsOtherAttributes`
   from the protocol. Preserve the signed byte order.
   `CmsContent.ComputeDigest` and `CheckContentDigest` check content
   binding. A matching digest still needs signature and signer verification.
1. Build `ValidationTrust` from [trusted anchors](/dotnet/x509-trust-anchors/),
   candidates and CRLs. Keep those bytes stable. Call
   `Validation.ValidateCms` with the expected content type, validation time
   and [attached](/dotnet/cms/) or [detached](/dotnet/validation/) content.
   Set `ValidationCompatibility` only for an explicitly selected policy.

For a [single issuer signature](/dotnet/x509-crypto/), pass both DER
certificates and parsing limits to `X509.VerifySignature`. It returns
`false` for a malformed certificate or a signature mismatch.
For a [certificate path](/dotnet/x509-path/), use
`Validation.ValidateCertificate` with the required `CertificateKeyUsage`.
`ValidationException.Status` reports the failed operation's native result.
On success, inspect `ValidationReport.RevocationChecked` and
`RemainingWork`. `AnchorIndex` identifies the certificate trust anchor
and is null for CMS. Pick a [RevocationPolicy](/dotnet/x509-revocation/)
before validation and check [CRL coverage](/dotnet/x509-crl/) and
[OCSP integration](/dotnet/x509-ocsp/) for the evidence available.

## Match card records, certificates and lists

- [PIV and TWIC identity](/dotnet/piv-card/) starts with `Chuid.Read` and
  the correct `ChuidProfile`. `Fascn.Read` and `Write` convert between the
  [25-byte FASC-N](/dotnet/fascn/) and its numeric fields. `ToString`
  omits personal data.
- [Certificate matching](/dotnet/credential-validation/) uses
  `Validation.ValidateCardCertificate` with the `CardProfile` and `CardKey`.
  Compare the borrowed identifiers in the `CardCertificateReport` against
  authenticated bytes. Check the [reader policy](/dotnet/piv-card-check/)
  for PIV authentication.
- `PivSecurity.Read` separates the mapping and signed content.
  `FindGroup` returns a nullable group number. After authenticating the
  envelope, use [LDS hashes](/dotnet/lds/). `LdsSecurityObject.Read` takes
  DER, and `ReadContent` accepts encoded octets with a joining buffer.
  `FindHash` locates the digest. Require `CheckHash` to return `true`
  for every required group.
- For [TWIC](/dotnet/twic/), use `TwicUuid.Read`, `Write` and `Matches`
  for NEXGEN card identifiers. Check list freshness with `TwicCcl.IsFresh`
  before calling `Contains` with the complete binary FASC-N. For barcodes,
  `Aamva.TryFindSubfile` and `TryFindField` distinguish absent data from a
  present empty field. Malformed input raises `ArgumentException`.
- For a private object, choose the `TwicKeyEncoding` for a card container,
  its contents or the ZTA field. `TwicPrivacy.ReadKey` writes a 16-byte
  key. `Encrypt` and `Decrypt` transform the object in place and return its
  new length. [Verify the recovered signed data](/dotnet/twic/) separately.

## Exchange a smart card command

For [APDU framing](/dotnet/apdu/), pass the same header, data,
`ApduFormat` and `ApduKind` to `Apdu.CommandSize` and `EncodeCommand`.
Send only the bytes written. `ReadResponse` borrows the returned payload
and exposes the status word separately. Use `ClassifyStatus` to obtain the
`ApduStatusClass`. A malformed frame raises `ArgumentException`.

## Open a secure channel

Each endpoint owns a session. Use a `using` declaration for cleanup.
Send exactly the produced data and keep the received status word separate
where the API takes it as an argument. If delivery becomes uncertain,
discard the session and establish a new channel.

### OSDP for a controller and peripheral

[Run a protected exchange](/dotnet/osdp-sc/) with `OsdpSecureChannel`.
Choose the `OsdpKeySource` and fresh challenges for `StartController` and
`StartPeripheral`. Exchange the proofs through `VerifyPeripheral`,
`CompletePeripheral` and `CompleteController`. Check `UsesInstallationKey`
against provisioning policy. Use `CiphertextSize` for framing and `Seal`
and `Open` for payloads. Retry `OsdpBufferTooSmallException` with more room.
`OsdpAuthenticationException` requires a new handshake.

### GlobalPlatform SCP03 and SCP11

Check `SupportsKeyLength` for the AES width before opening either protocol.

- [SCP03](/dotnet/scp/) uses `Scp03Configuration` with
  `Scp03Session.BeginCard` and `BeginHost`. Exchange the authentication
  command with `WriteExternalAuthentication`, `AcceptExternalAuthentication`
  and `FinishExternalAuthentication`. Change local response protection
  between exchanges with `BeginRmac` and `EndRmac`.
- [SCP11](/ffi/#scp11) uses `Scp11Session.PrepareHost` with the selected
  `Scp11Curve` and `Scp11Parameters`, including the `Scp11Variant`.
  Send `Scp11HostHandshake.CommandData`. On the card, size the reply with
  `CardReplySize` and open a provisional session with `CardReply`. For
  SCP11c, supply a `Scp11Authorize` delegate. A denial or exception aborts
  the session. On the host, call `Confirm` with the response and authorized
  card key.

Use `MessageCapacity` for each `SecureMessageOperation`. `ProtectCommand`
and `UnprotectCommand` update the `ApduCommandHeader` by reference.
Pair `ProtectResponse` with `UnprotectResponse`. `Abort` invalidates the
session. Inspect `Scp03Exception.Status` or `Scp11Exception.Status` for
the native error.

For [standalone SCP11 transcripts](/ffi/#standalone-scp11-transcripts),
keep the original command stable. `Scp11Transcript.SharedInfo` supplies
the context for `DeriveX963Sha256`. Use `ComputeReceipt`, `ResponseSize`
and `EncodeResponse` to build a reply. `ParseResponse` exposes the public
key and receipt as a `Scp11Response`. Require `VerifyReceipt` to succeed.

### Existing SCP01 and SCP02 cards

[Choose the TDEA protocol](/ffi/#scp01-and-scp02) with
`ScpTdeaSession.Supports` and `ScpTdeaProtocol`. Use
`ScpTdeaConfiguration.ForScp01` or `ForScp02`. Pair it with
`ScpTdeaChallenges.ForScp01` or `ForScp02Explicit`. Use
`DeriveScp02CardChallenge` for an implementation option with a pseudorandom
challenge.

For explicit initiation, call `BeginHost` and `BeginCard`.
`BuildExternalAuthenticate` produces a `ScpTdeaCommand` for
`AcceptExternalAuthenticate`. Pass the status to `FinishExternalAuthenticate`.
Implicit SCP02 uses `BeginImplicitHost` or `BeginImplicitCard` with the
sequence counter and application identifier.

Use `ProtectCommand` and `UnprotectCommand` for short commands. SCP02 also
supports `ProtectResponse` and `UnprotectResponse`. After `BeginResponseMac`,
end response protection with the card's `EndResponseMac` and the host's
`FinishResponseMac`. A failed operation raises `ScpTdeaException` with the
native `Status`.
