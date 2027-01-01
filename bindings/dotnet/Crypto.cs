// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Hash algorithms available through the native digest API.</summary>
public enum DigestAlgorithm : uint
{
    /// <summary>Deprecated: SHA-1 is disallowed for signature generation and legacy for verification.</summary>
    [Obsolete("Deprecated: SHA-1 is disallowed for signature generation and legacy for verification.", DiagnosticId = "TCDEP001")]
    Sha1 = HostConstants.Sha1,
    /// <summary>SHA-224, with a 28-byte digest.</summary>
    Sha224 = HostConstants.Sha224,
    /// <summary>SHA-256, with a 32-byte digest.</summary>
    Sha256 = HostConstants.Sha256,
    /// <summary>SHA-384, with a 48-byte digest.</summary>
    Sha384 = HostConstants.Sha384,
    /// <summary>SHA-512, with a 64-byte digest.</summary>
    Sha512 = HostConstants.Sha512,
    /// <summary>Deprecated: MD5 collisions are practical.</summary>
    [Obsolete("Deprecated: MD5 collisions are practical.", DiagnosticId = "TCDEP002")]
    Md5 = HostConstants.Md5,
}

/// <summary>Computes one-shot digests using the full native profile.</summary>
public static unsafe class Digest
{
    /// <summary>Gets the number of bytes needed to store the digest.</summary>
    /// <param name="algorithm">The hash algorithm to query.</param>
    /// <returns>The digest length in bytes, or zero if the algorithm is unavailable.</returns>
    public static int GetSize(DigestAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_digest_size(algorithm));
    }

    /// <summary>Hashes the input into a caller-provided buffer, which can overlap the input.</summary>
    /// <param name="algorithm">The hash algorithm to use.</param>
    /// <param name="input">The bytes to hash. This span may be empty.</param>
    /// <param name="output">The destination. Only the digest bytes are written on success.</param>
    /// <returns>The number of bytes written.</returns>
    /// <exception cref="ArgumentException">The output is shorter than the digest.</exception>
    /// <exception cref="NotSupportedException">The algorithm is unavailable.</exception>
    /// <exception cref="InvalidOperationException">The native digest operation failed.</exception>
    public static int Compute(DigestAlgorithm algorithm, ReadOnlySpan<byte> input, Span<byte> output)
    {
        int size = GetSize(algorithm);
        if (size == 0)
            throw new NotSupportedException($"The native library does not enable {algorithm}.");
        if (output.Length < size)
            throw new ArgumentException($"The digest needs {size} output bytes.", nameof(output));
        fixed (byte* data = input)
        fixed (byte* result = output)
        {
            int status = NativeCrypto.TC_FFI_digest(algorithm, new NativeBytes(data, input.Length),
                new NativeBuffer(result, output.Length));
            FfiStatus.Check(status, "Digest", outputLimit: true);
        }
        return size;
    }
}

/// <summary>Curves for ECDSA verification and full point arithmetic.</summary>
public enum EcCurve : uint
{
    /// <summary>Deprecated: P-192 is legacy, for verification only.</summary>
    [Obsolete("Deprecated: P-192 is legacy, for verification only.", DiagnosticId = "TCDEP005")]
    P192 = HostConstants.P192,
    /// <summary>NIST P-256.</summary>
    P256 = HostConstants.P256,
    /// <summary>NIST P-384.</summary>
    P384 = HostConstants.P384,
    /// <summary>NIST P-521.</summary>
    P521 = HostConstants.P521,
    /// <summary>brainpoolP256r1.</summary>
    BrainpoolP256 = HostConstants.BrainpoolP256,
    /// <summary>brainpoolP384r1.</summary>
    BrainpoolP384 = HostConstants.BrainpoolP384,
    /// <summary>brainpoolP512r1.</summary>
    BrainpoolP512 = HostConstants.BrainpoolP512,
}

/// <summary>Signs and verifies precomputed digests using ECDSA.</summary>
public static unsafe partial class Ecdsa
{
    /// <summary>Verifies a signature over a precomputed digest.</summary>
    /// <param name="curve">The curve of the signing key.</param>
    /// <param name="publicKey">An uncompressed SEC 1 public key starting with <c>04</c>.</param>
    /// <param name="digest">The digest of the signed message.</param>
    /// <param name="signature">The fixed-width big-endian signature scalars, <c>r</c> followed by <c>s</c>.</param>
    /// <returns><see langword="true"/> for a valid signature. Malformed keys and signatures return <see langword="false"/>.</returns>
    /// <exception cref="ArgumentException">The digest is empty.</exception>
    /// <exception cref="NotSupportedException">The curve is unavailable.</exception>
    /// <exception cref="InvalidOperationException">The native verification operation failed.</exception>
    public static bool VerifyDigest(EcCurve curve, ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_ecdsa_workspace_size(curve);
        nuint alignment = NativeCrypto.TC_FFI_ecdsa_workspace_alignment(curve);
        if (size == 0 || alignment == 0)
            throw new NotSupportedException($"The native library does not enable {curve} verification.");

        // An empty pinned span becomes a null pointer, which the ABI treats as an argument error.
        if (digest.IsEmpty)
            throw new ArgumentException("Provide the digest of the signed message.", nameof(digest));
        if (publicKey.IsEmpty || signature.IsEmpty)
            return false;

        using var storage = new NativeWorkspaceStorage(size, alignment);
        var workspace = storage.View();
        fixed (byte* key = publicKey)
        fixed (byte* hash = digest)
        fixed (byte* rawSignature = signature)
        {
            int status = NativeCrypto.TC_FFI_ecdsa_verify(curve, new NativeBytes(key, publicKey.Length),
                new NativeBytes(hash, digest.Length), new NativeBytes(rawSignature, signature.Length), &workspace);
            return FfiStatus.TryResult(status, "ECDSA verification");
        }
    }
}

/// <summary>Incremental transmission checksums using raw registers.</summary>
public static unsafe class Crc
{
    /// <summary>Return the updated raw 16-bit register.</summary>
    /// <param name="crc">Raw register from the preceding chunk or the protocol’s initial value.</param>
    /// <param name="data">Next bytes in transmission order.</param>
    /// <returns>Updated register to pass to the next chunk, before finalization.</returns>
    public static ushort Update16(ushort crc, ReadOnlySpan<byte> data)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = data)
            Check(NativeCrypto.TC_FFI_crc16_update(&crc, new NativeBytes(input, data.Length)));
        return crc;
    }

    /// <summary>Return the updated raw 32-bit register.</summary>
    /// <param name="crc">Raw register from the preceding chunk or the protocol’s initial value.</param>
    /// <param name="data">Next bytes in transmission order.</param>
    /// <returns>Updated register to pass to the next chunk, before finalization.</returns>
    public static uint Update32(uint crc, ReadOnlySpan<byte> data)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = data)
            Check(NativeCrypto.TC_FFI_crc32_update(&crc, new NativeBytes(input, data.Length)));
        return crc;
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "CRC");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_crc16_update(ushort* crc, NativeBytes data);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_crc32_update(uint* crc, NativeBytes data);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_digest_size(DigestAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_digest(DigestAlgorithm algorithm, NativeBytes data, NativeBuffer output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ecdsa_workspace_size(EcCurve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ecdsa_workspace_alignment(EcCurve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_ecdsa_verify(EcCurve curve, NativeBytes publicKey, NativeBytes digest, NativeBytes signature, NativeWorkspace* workspace);
}
