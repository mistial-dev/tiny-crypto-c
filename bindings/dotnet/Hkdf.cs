// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Independently selectable HKDF operations.</summary>
public enum HkdfOperation : uint
{
    /// <summary>Extract a pseudorandom key.</summary>
    Extract = HostConstants.HkdfExtract,
    /// <summary>Expand a pseudorandom key.</summary>
    Expand = HostConstants.HkdfExpand,
    /// <summary>Extract and expand in one call.</summary>
    Derive = HostConstants.HkdfDerive,
}

/// <summary>RFC 5869 HKDF. Keep each output span separate from every input.</summary>
public static unsafe class Hkdf
{
    /// <summary>Maximum number of input key material parts per call.</summary>
    public const int MaxParts = HostConstants.KdfMaxParts;

    /// <summary>Return the digest length in bytes, or zero for an unavailable operation.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="operation">HKDF step to query.</param>
    /// <returns>Bytes per digest block, or zero when unavailable.</returns>
    public static int GetSize(DigestAlgorithm algorithm, HkdfOperation operation)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_hkdf_size(algorithm, operation));
    }

    /// <summary>Write one digest to prk and return the byte count. The salt may be empty.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="salt">Salt bytes for the extraction step. An empty salt is permitted.</param>
    /// <param name="ikm">Input key material to extract.</param>
    /// <param name="prk">Space for one full pseudorandom key digest.</param>
    /// <returns>Number of bytes written.</returns>
    public static int Extract(DigestAlgorithm algorithm, ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> ikm, Span<byte> prk)
    {
        int size = ExtractSize(algorithm);
        fixed (byte* s = salt)
        fixed (byte* i = ikm)
        fixed (byte* p = prk)
            Check(NativeCrypto.TC_FFI_hkdf_extract(algorithm, new NativeBytes(s, salt.Length),
                new NativeBytes(i, ikm.Length), new NativeBuffer(p, prk.Length)));
        return size;
    }

    /// <summary>Expand a key at least one digest long into 1 byte to 255 digest lengths of output.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="prk">Pseudorandom key of at least one digest length.</param>
    /// <param name="info">Protocol context binding the derived bytes to their use.</param>
    /// <param name="output">Destination whose length in bytes specifies the requested output.</param>
    public static void Expand(DigestAlgorithm algorithm, ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        fixed (byte* p = prk)
        fixed (byte* context = info)
        fixed (byte* result = output)
            Check(NativeCrypto.TC_FFI_hkdf_expand(algorithm, new NativeBytes(p, prk.Length),
                new NativeBytes(context, info.Length), new NativeBuffer(result, output.Length)));
    }

    /// <summary>Extract and expand into the entire output span, from 1 byte to 255 digest lengths.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="salt">Salt bytes for the extraction step. An empty salt is permitted.</param>
    /// <param name="ikm">Input key material to extract.</param>
    /// <param name="info">Protocol context binding the derived bytes to their use.</param>
    /// <param name="output">Destination whose length in bytes specifies the requested output.</param>
    public static void Derive(DigestAlgorithm algorithm, ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> info, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        fixed (byte* s = salt)
        fixed (byte* i = ikm)
        fixed (byte* context = info)
        fixed (byte* result = output)
            Check(NativeCrypto.TC_FFI_hkdf_derive(algorithm, new NativeBytes(s, salt.Length),
                new NativeBytes(i, ikm.Length), new NativeBytes(context, info.Length), new NativeBuffer(result, output.Length)));
    }

    /// <summary>Extract one digest from up to MaxParts inputs, read in order without separators.
    /// Returns the number of bytes written. An empty list represents empty input.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="salt">Salt bytes for the extraction step. An empty salt is permitted.</param>
    /// <param name="ikm">Input key fragments, concatenated in order without separators.</param>
    /// <param name="prk">Space for one full pseudorandom key digest.</param>
    /// <returns>Number of bytes written.</returns>
    public static int ExtractParts(DigestAlgorithm algorithm, ReadOnlySpan<byte> salt,
        ReadOnlySpan<ReadOnlyMemory<byte>> ikm, Span<byte> prk)
    {
        int size = ExtractSize(algorithm);
        ProcessParts(algorithm, salt, ikm, default, prk, extract: true);
        return size;
    }

    /// <summary>Derive 1 to 255 digest lengths from the concatenation of up to MaxParts inputs.
    /// The native implementation clears the intermediate key. Keep all inputs stable during the call.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="salt">Salt bytes for the extraction step. An empty salt is permitted.</param>
    /// <param name="ikm">Input key fragments, concatenated in order without separators.</param>
    /// <param name="info">Protocol context binding the derived bytes to their use.</param>
    /// <param name="output">Destination whose length in bytes specifies the requested output.</param>
    public static void DeriveParts(DigestAlgorithm algorithm, ReadOnlySpan<byte> salt,
        ReadOnlySpan<ReadOnlyMemory<byte>> ikm, ReadOnlySpan<byte> info, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        ProcessParts(algorithm, salt, ikm, info, output, extract: false);
    }

    private static int ExtractSize(DigestAlgorithm algorithm)
    {
        int size = GetSize(algorithm, HkdfOperation.Extract);
        return size != 0 ? size : throw new NotSupportedException("HKDF extraction unavailable.");
    }

    private static void ProcessParts(DigestAlgorithm algorithm, ReadOnlySpan<byte> salt,
        ReadOnlySpan<ReadOnlyMemory<byte>> ikm, ReadOnlySpan<byte> info, Span<byte> output, bool extract)
    {
        using var pins = NativeCrypto.PinKdfParts(ikm, nameof(ikm));
        fixed (NativeBytes* parts = pins.Descriptors)
        fixed (byte* s = salt)
        fixed (byte* context = info)
        fixed (byte* result = output)
        {
            int status = extract
                ? NativeCrypto.TC_FFI_hkdf_extract_parts(algorithm, new NativeBytes(s, salt.Length),
                    parts, (nuint)ikm.Length, new NativeBuffer(result, output.Length))
                : NativeCrypto.TC_FFI_hkdf_derive_parts(algorithm, new NativeBytes(s, salt.Length),
                    parts, (nuint)ikm.Length, new NativeBytes(context, info.Length), new NativeBuffer(result, output.Length));
            Check(status);
        }
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "HKDF", outputLimit: true);
}

/// <summary>PBKDF2-HMAC with a binary password and salt (RFC 8018 section 5.2).</summary>
public static unsafe class Pbkdf2
{
    /// <summary>Return the digest length in bytes, or zero when unavailable.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <returns>Bytes per digest block, or zero when unavailable.</returns>
    public static int GetSize(DigestAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_pbkdf2_size(algorithm));
    }

    /// <summary>Fill a nonempty, disjoint output. Each digest block costs iterations HMAC calls.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="password">Password bytes in the application’s chosen encoding.</param>
    /// <param name="salt">Salt bytes stored with the iteration count.</param>
    /// <param name="iterations">HMAC iterations per output block.</param>
    /// <param name="maxHmacCalls">Upper bound on total HMAC calls across all output blocks.</param>
    /// <param name="output">Destination whose length in bytes specifies the requested output.</param>
    /// <exception cref="OverflowException">The total exceeds maxHmacCalls. Output is unchanged.</exception>
    public static void Derive(DigestAlgorithm algorithm, ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt, uint iterations, uint maxHmacCalls, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        fixed (byte* p = password)
        fixed (byte* s = salt)
        fixed (byte* result = output)
            NativeCrypto.CheckKdf(NativeCrypto.TC_FFI_pbkdf2_derive_bounded(algorithm, new NativeBytes(p, password.Length), new NativeBytes(s, salt.Length), iterations, maxHmacCalls, new NativeBuffer(result, output.Length)), "PBKDF2");
    }
}

/// <summary>Single-step derivation with SHA and encoded FixedInfo.</summary>
public static unsafe class Sskdf
{
    /// <summary>Maximum number of FixedInfo fragments per call.</summary>
    public const int MaxParts = HostConstants.KdfMaxParts;

    /// <summary>Return the digest length in bytes, or zero when unavailable.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <returns>Bytes per digest block, or zero when unavailable.</returns>
    public static int GetSize(DigestAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_sskdf_size(algorithm));
    }

    /// <summary>Fill a nonempty destination disjoint from the shared secret and FixedInfo.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="secret">Shared secret in the encoding required by the protocol.</param>
    /// <param name="info">Protocol context binding the derived bytes to their use.</param>
    /// <param name="output">Destination whose length in bytes specifies the requested output.</param>
    public static void Derive(DigestAlgorithm algorithm, ReadOnlySpan<byte> secret,
        ReadOnlySpan<byte> info, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        fixed (byte* z = secret)
        fixed (byte* context = info)
        fixed (byte* result = output)
            NativeCrypto.CheckKdf(NativeCrypto.TC_FFI_sskdf_derive(algorithm, new NativeBytes(z, secret.Length), new NativeBytes(context, info.Length), new NativeBuffer(result, output.Length)),
                "SSKDF");
    }

    /// <summary>Derive from a nonempty secret and up to MaxParts FixedInfo fragments.
    /// An empty list supplies empty FixedInfo. Each block reads the fragments in order,
    /// without separators. Keep every input stable and separate from the nonempty output
    /// for the duration of the call.</summary>
    /// <param name="algorithm">Digest used by this derivation.</param>
    /// <param name="secret">Shared secret in the encoding required by the protocol.</param>
    /// <param name="info">Ordered FixedInfo fragments. Empty supplies zero context bytes.</param>
    /// <param name="output">Destination whose length in bytes specifies the requested output.</param>
    public static void DeriveParts(DigestAlgorithm algorithm, ReadOnlySpan<byte> secret,
        ReadOnlySpan<ReadOnlyMemory<byte>> info, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        using var pins = NativeCrypto.PinKdfParts(info, nameof(info));
        fixed (NativeBytes* parts = pins.Descriptors)
        fixed (byte* z = secret)
        fixed (byte* result = output)
            NativeCrypto.CheckKdf(NativeCrypto.TC_FFI_sskdf_derive_parts(algorithm, new NativeBytes(z, secret.Length), parts, (nuint)info.Length, new NativeBuffer(result, output.Length)),
                "SSKDF");
    }
}

internal static unsafe partial class NativeCrypto
{
    internal static PinnedParts PinKdfParts(ReadOnlySpan<ReadOnlyMemory<byte>> parts, string name)
    {
        if (parts.Length > HostConstants.KdfMaxParts)
            throw new ArgumentOutOfRangeException(name);
        return new PinnedParts(parts);
    }

    internal static void CheckKdf(int status, string name) =>
        FfiStatus.Check(status, name);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_pbkdf2_size(DigestAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_pbkdf2_derive_bounded(DigestAlgorithm algorithm, NativeBytes password, NativeBytes salt, uint iterations, uint maxHmacCalls,
        NativeBuffer output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_sskdf_size(DigestAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_sskdf_derive(DigestAlgorithm algorithm, NativeBytes secret, NativeBytes info, NativeBuffer output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_sskdf_derive_parts(DigestAlgorithm algorithm, NativeBytes secret, NativeBytes* info, nuint count, NativeBuffer output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_hkdf_size(DigestAlgorithm algorithm, HkdfOperation operation);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hkdf_extract(DigestAlgorithm algorithm, NativeBytes salt, NativeBytes ikm, NativeBuffer prk);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hkdf_expand(DigestAlgorithm algorithm, NativeBytes prk, NativeBytes info, NativeBuffer output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hkdf_derive(DigestAlgorithm algorithm, NativeBytes salt, NativeBytes ikm, NativeBytes info,
        NativeBuffer output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hkdf_extract_parts(DigestAlgorithm algorithm, NativeBytes salt, NativeBytes* ikm, nuint count, NativeBuffer prk);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hkdf_derive_parts(DigestAlgorithm algorithm, NativeBytes salt, NativeBytes* ikm, nuint count, NativeBytes info,
        NativeBuffer output);
}
