// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Footgun switches a native library was built with.</summary>
[Flags]
public enum FootgunSwitches : uint
{
    /// <summary>No footgun operation is available.</summary>
    None = 0,
    /// <summary>TC_FOOTGUN_SHORT_TAGS.</summary>
    ShortTags = HostConstants.FootgunShortTags,
    /// <summary>TC_FOOTGUN_SINGLE_DES.</summary>
    SingleDes = HostConstants.FootgunSingleDes,
    /// <summary>TC_FOOTGUN_DES_WEAK_KEYS.</summary>
    DesWeakKeys = HostConstants.FootgunDesWeakKeys,
    /// <summary>TC_FOOTGUN_RSA_RAW.</summary>
    RsaRaw = HostConstants.FootgunRsaRaw,
    /// <summary>TC_FOOTGUN_EAX_PRIME.</summary>
    EaxPrime = HostConstants.FootgunEaxPrime,
    /// <summary>TC_FOOTGUN_CITE_TEST_OIDS.</summary>
    CiteTestOids = HostConstants.FootgunCiteTestOids,
    /// <summary>TC_FOOTGUN_UNSIGNED_CHUID.</summary>
    UnsignedChuid = HostConstants.FootgunUnsignedChuid,
    /// <summary>TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE.</summary>
    UncheckedSigningCertificate = HostConstants.FootgunUncheckedSigningCertificate,
}

/// <summary>
/// Operations that are actively dangerous. Using one raises a TCFG diagnostic that the application
/// has to suppress, and the native library needs the matching footgun switch.
/// </summary>
/// <remarks>
/// TCFG001 tags below 8 bytes, TCFG004 raw RSA (<see cref="Rsa.RawPublic"/> and
/// <see cref="RsaOperation"/>), TCFG005 EAX-prime (<see cref="AeadMode"/>), TCFG007 unsigned
/// TWIC CHUIDs (<see cref="ChuidProfile"/>) and TCFG008 the unchecked signing certificate
/// (<see cref="SigningCertificateRule"/>).
/// </remarks>
public static partial class Footguns
{
    /// <summary>Footgun switches of the loaded native library.</summary>
    public static FootgunSwitches Enabled
    {
        get
        {
            NativeAbi.CheckAbi();
            return (FootgunSwitches)NativeCrypto.TC_FFI_footguns();
        }
    }

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): minimum one-shot MAC tag bytes. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static int GetShortMacMinimumSize(MacAlgorithm algorithm) =>
        Mac.MinimumSize(algorithm, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): generate a short MAC tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static void ComputeShortMac(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, Span<byte> tag) =>
        Mac.Generate(algorithm, key, message, tag, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): verify a short MAC tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static bool VerifyShortMac(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> tag) =>
        Mac.Check(algorithm, key, message, tag, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): minimum KMAC256 tag bytes. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static int GetShortKmac256MinimumSize() =>
        Kmac256.MinimumSize(shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): generate a short KMAC256 tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static void ComputeShortKmac256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message,
        Span<byte> tag, ReadOnlySpan<byte> customization = default) =>
        Kmac256.Generate(key, message, tag, customization, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): verify a short KMAC256 tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static bool VerifyShortKmac256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> tag, ReadOnlySpan<byte> customization = default) =>
        Kmac256.Check(key, message, tag, customization, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): finish a KMAC256 stream with a short tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static int FinishShortKmac256(IncrementalKmac256 stream, Span<byte> tag) =>
        stream.FinishShort(tag);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): generate a short ISO 9797-1 tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static void ComputeShortIso9797(Iso9797Algorithm algorithm, Iso9797Padding padding,
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> tag) =>
        Iso9797.Generate(algorithm, padding, key, message, tag, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): verify a short ISO 9797-1 tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static bool VerifyShortIso9797(Iso9797Algorithm algorithm, Iso9797Padding padding,
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> tag) =>
        Iso9797.Check(algorithm, padding, key, message, tag, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): encrypt with a short authentication tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static void SealShortTag(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag) =>
        Aead.Encrypt(mode, key, nonce, aad, plaintext, ciphertext, tag, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): verify a short tag and decrypt. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static bool TryOpenShortTag(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext) =>
        Aead.Decrypt(mode, key, nonce, aad, ciphertext, tag, plaintext, shortTag: true);

    /// <summary>Footgun (TC_FOOTGUN_SHORT_TAGS): an AES-GCM stream with a 4 byte tag. A tag below 8 bytes can be forged by guessing.</summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG001")]
    public static GcmSealer CreateShortTagGcmSealer(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        int tagLength = 4) =>
        new(key, nonce, tagLength, shortTag: true);
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_footguns();
}
