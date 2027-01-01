// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Fixed-output KMAC256 as specified in NIST SP 800-185, section 4.</summary>
/// <remarks>
/// Choose the protocol tag length before verification. The tag length and customization
/// are inputs to KMAC256. The native minimum is eight bytes by default. Builds can set
/// TC_MIN_TAG_LEN from 8 through 16 bytes. Select shortTag only for lengths from four
/// bytes through the configured minimum minus one.
/// </remarks>
public static unsafe class Kmac256
{
    /// <summary>Minimum tag bytes for this policy, or zero if KMAC256 is disabled.</summary>
    /// <returns>Minimum tag length in bytes, or zero when unavailable.</returns>
    public static int GetMinimumSize() => MinimumSize(shortTag: false);

    internal static int MinimumSize(bool shortTag)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_kmac256_minimum_size(shortTag ? 1u : 0u));
    }

    /// <summary>Check availability of the requested operation in the native build.</summary>
    /// <param name="operation">KMAC256 operation required by the caller.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool IsAvailable(MacOperation operation)
    {
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_kmac256_available(operation) != 0;
    }

    /// <summary>Fill the exact tag span. Keep the output separate from all inputs.</summary>
    /// <param name="key">Secret authentication key.</param>
    /// <param name="message">Complete bytes to authenticate.</param>
    /// <param name="tag">Destination for the tag. Its length selects the transmitted tag size.</param>
    /// <param name="customization">
    /// Application-specific domain separator. Use the same bytes for verification.
    /// </param>
    /// <exception cref="ArgumentException">
    /// The tag length or another argument violates the selected MAC policy.
    /// </exception>
    public static void Compute(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> tag,
        ReadOnlySpan<byte> customization = default) =>
        Generate(key, message, tag, customization, shortTag: false);

    internal static void Generate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> tag,
        ReadOnlySpan<byte> customization, bool shortTag)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* c = customization)
        fixed (byte* t = tag)
            Mac.Check(NativeCrypto.TC_FFI_kmac256_generate(shortTag ? 1u : 0u, new NativeBytes(k, key.Length),
                new NativeBytes(m, message.Length), new NativeBytes(c, customization.Length), new NativeBuffer(t, tag.Length)));
    }

    /// <summary>Return false for a tag mismatch. Invalid lengths raise an argument exception.</summary>
    /// <param name="key">Secret authentication key.</param>
    /// <param name="message">Complete bytes to authenticate.</param>
    /// <param name="tag">Tag supplied with the message, with the length required by the protocol.</param>
    /// <param name="customization">
    /// Application-specific domain separator. Use the same bytes for verification.
    /// </param>
    /// <returns>True when the supplied tag matches the message. False on mismatch.</returns>
    /// <exception cref="ArgumentException">
    /// The tag length or another argument violates the selected MAC policy.
    /// </exception>
    public static bool Verify(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> tag, ReadOnlySpan<byte> customization = default) =>
        Check(key, message, tag, customization, shortTag: false);

    internal static bool Check(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> tag, ReadOnlySpan<byte> customization, bool shortTag)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* c = customization)
        fixed (byte* t = tag)
            return Mac.CheckVerification(NativeCrypto.TC_FFI_kmac256_verify(shortTag ? 1u : 0u,
                new NativeBytes(k, key.Length), new NativeBytes(m, message.Length), new NativeBytes(c, customization.Length),
                new NativeBytes(t, tag.Length)));
    }
}

/// <summary>Generate a KMAC256 tag over successive chunks of one message.</summary>
public sealed unsafe class IncrementalKmac256 : IDisposable
{
    private readonly IncrementalState state;

    /// <summary>Borrow the key and customization for initialization only.</summary>
    /// <param name="key">Secret authentication key.</param>
    /// <param name="customization">
    /// Application-specific domain separator. Use the same bytes for verification.
    /// </param>
    /// <exception cref="NotSupportedException">The native build omits streaming KMAC256.</exception>
    public IncrementalKmac256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> customization = default)
    {
        NativeAbi.CheckAbi();
        fixed (byte* custom = customization)
            state = IncrementalState.Create(new NativeBytes(custom, customization.Length), null,
                NativeCrypto.TC_FFI_kmac256_workspace_size(), key,
                static (c, keyBytes, ws) => NativeCrypto.TC_FFI_kmac256_init(keyBytes, c, ws),
                NativeCrypto.TC_FFI_kmac256_final, NativeCrypto.TC_FFI_mac_stream_clear);
    }

    /// <summary>Append a chunk in order. The stream borrows the input for this call.</summary>
    /// <param name="input">Next message bytes in order. Empty input is permitted.</param>
    public void AppendData(ReadOnlySpan<byte> input) =>
        state.Process(input, NativeCrypto.TC_FFI_mac_stream_update);

    /// <summary>
    /// Bind the exact tag length, fill the span and return its length. Success consumes the stream.
    /// Follow the configured tag length policy described by <see cref="Kmac256"/>.
    /// </summary>
    /// <param name="tag">Destination for the tag. Its length selects the transmitted tag size.</param>
    /// <returns>Number of tag bytes written.</returns>
    /// <exception cref="ArgumentException">The requested length is invalid. Retry with a valid span.</exception>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public int Finish(Span<byte> tag) => state.Finish(tag);

    internal int FinishShort(Span<byte> tag) => state.Finish(tag, shortTag: true);

    /// <summary>Wipe unfinished state and release the workspace. Repeated calls are safe.</summary>
    public void Dispose() => state.Dispose();
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_kmac256_minimum_size(uint policy);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_kmac256_available(MacOperation operation);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_kmac256_generate(uint policy, NativeBytes key,
        NativeBytes message, NativeBytes custom, NativeBuffer tag);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_kmac256_verify(uint policy, NativeBytes key,
        NativeBytes message, NativeBytes custom, NativeBytes tag);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_kmac256_workspace_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_kmac256_init(NativeBytes key, NativeBytes custom, NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_kmac256_final(NativeWorkspace* workspace, uint policy,
        NativeBuffer tag);
}
