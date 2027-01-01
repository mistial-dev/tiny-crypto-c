// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics.CodeAnalysis;
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>AES authenticated encryption modes.</summary>
public enum AeadMode : uint
{
    /// <summary>Galois/Counter Mode.</summary>
    Gcm = HostConstants.AesGcm,
    /// <summary>Counter with CBC-MAC.</summary>
    Ccm = HostConstants.AesCcm,
    /// <summary>EAX.</summary>
    Eax = HostConstants.AesEax,
    /// <summary>
    /// Footgun (TC_FOOTGUN_EAX_PRIME): C12.22 header as nonce, empty AAD and a four-byte tag.
    /// </summary>
    /// <remarks>See docs/footguns-dotnet.md.</remarks>
    [Experimental("TCFG005")]
    EaxPrime = HostConstants.AesEaxPrime,
}

/// <summary>Use a unique nonce per key and a fixed protocol tag length.</summary>
public static unsafe class Aead
{
    /// <summary>Check encryption support for this key length in bytes.</summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="keyLength">Key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool CanSeal(AeadMode mode, int keyLength)
    {
        NativeAbi.CheckAbi();
        return keyLength > 0 && NativeCrypto.TC_FFI_aead_can_seal(mode, (nuint)keyLength) != 0;
    }

    /// <summary>Check decryption support for this key length in bytes.</summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="keyLength">Key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool CanOpen(AeadMode mode, int keyLength)
    {
        NativeAbi.CheckAbi();
        return keyLength > 0 && NativeCrypto.TC_FFI_aead_can_open(mode, (nuint)keyLength) != 0;
    }

    /// <summary>Encrypt one message and produce a separate authentication tag.</summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="key">AES key for this message.</param>
    /// <param name="nonce">Nonce unique under this key. EAX Prime uses the C12.22 header, longer than 16 bytes.</param>
    /// <param name="aad">Authenticated but unencrypted bytes. Use an empty span with EAX Prime.</param>
    /// <param name="plaintext">Message bytes to encrypt.</param>
    /// <param name="ciphertext">Destination with room for one byte per plaintext byte.</param>
    /// <param name="tag">Destination for the tag. Its length selects the transmitted tag size. CCM, EAX and GCM tags are at least 8 bytes.</param>
    /// <exception cref="ArgumentException">
    /// A key, nonce, tag, buffer length or overlap violates the selected mode’s requirements.
    /// </exception>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public static void Seal(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext,
        Span<byte> tag) =>
        Encrypt(mode, key, nonce, aad, plaintext, ciphertext, tag, IsEaxPrime(mode));

    internal static void Encrypt(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext,
        Span<byte> tag, bool shortTag)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* n = nonce)
        fixed (byte* a = aad)
        fixed (byte* p = plaintext)
        fixed (byte* c = ciphertext)
        fixed (byte* t = tag)
            Check(NativeCrypto.TC_FFI_aead_seal(mode, shortTag ? 1u : 0u,
                new NativeBytes(k, key.Length), new NativeBytes(n, nonce.Length), new NativeBytes(a, aad.Length),
                new NativeBytes(p, plaintext.Length), new NativeBuffer(c, ciphertext.Length), new NativeBuffer(t, tag.Length)));
    }

    /// <summary>
    /// Verify the tag and decrypt the message. A mismatch clears the affected plaintext bytes.
    /// </summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="key">AES key for this message.</param>
    /// <param name="nonce">Nonce unique under this key. EAX Prime uses the C12.22 header, longer than 16 bytes.</param>
    /// <param name="aad">Authenticated but unencrypted bytes. Use an empty span with EAX Prime.</param>
    /// <param name="ciphertext">Encrypted message without the tag.</param>
    /// <param name="tag">Tag supplied with the message, with the length required by the protocol.</param>
    /// <param name="plaintext">
    /// Destination with room for one byte per ciphertext byte. Consume it only on success.
    /// </param>
    /// <returns>True on successful authentication. False on tag mismatch.</returns>
    /// <exception cref="ArgumentException">
    /// A key, nonce, tag, buffer length or overlap violates the selected mode’s requirements.
    /// </exception>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public static bool TryOpen(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag,
        Span<byte> plaintext) =>
        Decrypt(mode, key, nonce, aad, ciphertext, tag, plaintext, IsEaxPrime(mode));

    private static bool IsEaxPrime(AeadMode mode) => (uint)mode == HostConstants.AesEaxPrime;

    internal static bool Decrypt(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag,
        Span<byte> plaintext, bool shortTag)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* n = nonce)
        fixed (byte* a = aad)
        fixed (byte* p = plaintext)
        fixed (byte* c = ciphertext)
        fixed (byte* t = tag)
        {
            int status = NativeCrypto.TC_FFI_aead_open(mode, shortTag ? 1u : 0u,
                new NativeBytes(k, key.Length), new NativeBytes(n, nonce.Length), new NativeBytes(a, aad.Length),
                new NativeBytes(c, ciphertext.Length), new NativeBytes(t, tag.Length), new NativeBuffer(p, plaintext.Length));
            return FfiStatus.TryResult(status, "AEAD open", outputLimit: true);
        }
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "AEAD", outputLimit: true);
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_aead_can_seal(AeadMode mode, nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_aead_can_open(AeadMode mode, nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_aead_seal(AeadMode mode, uint policy,
        NativeBytes key, NativeBytes nonce, NativeBytes aad,
        NativeBytes plaintext, NativeBuffer ciphertext, NativeBuffer tag);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_aead_open(AeadMode mode, uint policy,
        NativeBytes key, NativeBytes nonce, NativeBytes aad,
        NativeBytes ciphertext, NativeBytes tag, NativeBuffer plaintext);
}
