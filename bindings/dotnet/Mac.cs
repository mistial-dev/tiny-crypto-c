// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Operation to query for a message authentication algorithm.</summary>
public enum MacOperation : uint
{
    /// <summary>One-shot tag generation.</summary>
    Generate = HostConstants.MacGenerate,
    /// <summary>One-shot tag verification.</summary>
    Verify = HostConstants.MacVerify,
    /// <summary>Incremental tag generation.</summary>
    Stream = HostConstants.MacStream,
}

/// <summary>Message authentication algorithms. Query each operation independently.</summary>
public enum MacAlgorithm : uint
{
    /// <summary>Deprecated: SHA-1 is disallowed for signature generation and legacy for verification.</summary>
    [Obsolete("Deprecated: SHA-1 is disallowed for signature generation and legacy for verification.", DiagnosticId = "TCDEP001")]
    HmacSha1 = HostConstants.HmacSha1,
    /// <summary>HMAC-SHA-224.</summary>
    HmacSha224 = HostConstants.HmacSha224,
    /// <summary>HMAC-SHA-256.</summary>
    HmacSha256 = HostConstants.HmacSha256,
    /// <summary>HMAC-SHA-384.</summary>
    HmacSha384 = HostConstants.HmacSha384,
    /// <summary>HMAC-SHA-512.</summary>
    HmacSha512 = HostConstants.HmacSha512,
    /// <summary>AES-CMAC.</summary>
    AesCmac = HostConstants.AesCmac,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesCmac = HostConstants.DesCmac,
    /// <summary>Dynamic AES-CMAC. Use IncrementalMac and Mac.Verify with full 16-byte tags.</summary>
    AesDynamicCmac = HostConstants.AesDynamicCmac,
}

/// <summary>Use the protocol's fixed tag length for generation and verification.</summary>
public static unsafe class Mac
{
    /// <summary>Minimum one-shot tag bytes, or zero if neither direction supports this policy.</summary>
    /// <param name="algorithm">MAC construction agreed with the peer.</param>
    /// <returns>Minimum permitted tag bytes, or zero when unavailable.</returns>
    public static int GetMinimumSize(MacAlgorithm algorithm) => MinimumSize(algorithm, shortTag: false);

    internal static int MinimumSize(MacAlgorithm algorithm, bool shortTag)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_mac_minimum_size(algorithm, shortTag ? 1u : 0u));
    }

    /// <summary>Return the full generation size in bytes, or zero when unavailable.</summary>
    /// <param name="algorithm">MAC construction agreed with the peer.</param>
    /// <returns>Full tag length in bytes, or zero when unavailable.</returns>
    public static int GetGenerationSize(MacAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_mac_generate_size(algorithm));
    }

    /// <summary>Return the full verification size in bytes, or zero when unavailable.</summary>
    /// <param name="algorithm">MAC construction agreed with the peer.</param>
    /// <returns>Full tag length in bytes, or zero when unavailable.</returns>
    public static int GetVerificationSize(MacAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_mac_verify_size(algorithm));
    }

    /// <summary>Fill the entire tag span. Tags below 8 bytes are in <see cref="Footguns"/>.</summary>
    /// <param name="algorithm">MAC construction agreed with the peer.</param>
    /// <param name="key">Secret authentication key.</param>
    /// <param name="message">Complete bytes to authenticate.</param>
    /// <param name="tag">Destination for the tag. Its length selects the transmitted tag size.</param>
    /// <exception cref="ArgumentException">
    /// The tag length or another argument violates the selected MAC policy.
    /// </exception>
    public static void Compute(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, Span<byte> tag) =>
        Generate(algorithm, key, message, tag, shortTag: false);

    internal static void Generate(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, Span<byte> tag, bool shortTag)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* t = tag)
            Check(NativeCrypto.TC_FFI_mac_generate(algorithm, shortTag ? 1u : 0u,
                new NativeBytes(k, key.Length), new NativeBytes(m, message.Length), new NativeBuffer(t, tag.Length)));
    }

    /// <summary>Return false for a mismatched tag. Check the protocol length before calling.</summary>
    /// <param name="algorithm">MAC construction agreed with the peer.</param>
    /// <param name="key">Secret authentication key.</param>
    /// <param name="message">Complete bytes to authenticate.</param>
    /// <param name="tag">Tag supplied with the message, with the length required by the protocol.</param>
    /// <returns>True when the supplied tag matches the message. False on mismatch.</returns>
    /// <exception cref="ArgumentException">
    /// The tag length or another argument violates the selected MAC policy.
    /// </exception>
    public static bool Verify(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> tag) =>
        Check(algorithm, key, message, tag, shortTag: false);

    internal static bool Check(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> tag, bool shortTag)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* t = tag)
            return CheckVerification(NativeCrypto.TC_FFI_mac_verify(algorithm, shortTag ? 1u : 0u,
                new NativeBytes(k, key.Length), new NativeBytes(m, message.Length), new NativeBytes(t, tag.Length)));
    }

    internal static bool CheckVerification(int status) =>
        FfiStatus.TryResult(status, "MAC verification");

    internal static void Check(int status) =>
        FfiStatus.Check(status, "MAC");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_minimum_size(MacAlgorithm algorithm, uint policy);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_generate_size(MacAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_verify_size(MacAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_generate(MacAlgorithm algorithm, uint policy,
        NativeBytes key, NativeBytes message, NativeBuffer tag);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_verify(MacAlgorithm algorithm, uint policy,
        NativeBytes key, NativeBytes message, NativeBytes tag);
}
