// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>NXP AN12304 primitives. The caller owns framing, padding and counter allocation.</summary>
public static unsafe class Lrp
{
    /// <summary>Evaluate packed high-first nibbles into a 16-byte output.</summary>
    /// <param name="key">16-byte AES key.</param>
    /// <param name="index">Updated key index, 0 to 3.</param>
    /// <param name="input">(nibbles + 1) / 2 bytes, high nibble first.</param>
    /// <param name="nibbles">0 to 32.</param>
    /// <param name="finalize">Apply the final step.</param>
    /// <param name="output">Exactly 16 bytes, disjoint from key and input. Unchanged on failure.</param>
    /// <exception cref="ArgumentOutOfRangeException">nibbles is negative.</exception>
    /// <exception cref="ArgumentException">A length or index is invalid.</exception>
    /// <exception cref="NotSupportedException">The native library lacks LRP.</exception>
    /// <exception cref="InvalidOperationException">AES failed.</exception>
    public static void Evaluate(ReadOnlySpan<byte> key, uint index, ReadOnlySpan<byte> input,
        int nibbles, bool finalize, Span<byte> output)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(nibbles);
        NativeAbi.CheckAbi();
        fixed (byte* keyPtr = key, inputPtr = input, outputPtr = output)
            FfiStatus.Check(NativeCrypto.TC_FFI_lrp_eval(new NativeBytes(keyPtr, key.Length), index,
                new NativeBytes(inputPtr, input.Length), (nuint)nibbles, finalize ? 1u : 0u,
                new NativeBuffer(outputPtr, output.Length)), "LRP evaluation");
    }

    /// <summary>Transform whole blocks in place, starting at the supplied counter.</summary>
    /// <param name="key">16-byte AES key.</param>
    /// <param name="index">Updated key index, 0 to 3.</param>
    /// <param name="counter">Counter of the first block. Never reuse a value under one key.</param>
    /// <param name="direction">Encrypt or decrypt.</param>
    /// <param name="data">A multiple of 16 bytes, disjoint from key.</param>
    /// <exception cref="ArgumentException">A length, index or direction is invalid. data is unchanged.</exception>
    /// <exception cref="OverflowException">A block would need a counter above 2^32 - 1. data is unchanged.</exception>
    /// <exception cref="NotSupportedException">The native library lacks LRP.</exception>
    /// <exception cref="InvalidOperationException">AES failed. data is wiped.</exception>
    public static void Crypt(ReadOnlySpan<byte> key, uint index, uint counter,
        CipherDirection direction, Span<byte> data)
    {
        NativeAbi.CheckAbi();
        fixed (byte* keyPtr = key, dataPtr = data)
            FfiStatus.Check(NativeCrypto.TC_FFI_lrp_crypt(new NativeBytes(keyPtr, key.Length),
                index, counter, (uint)direction, new NativeBuffer(dataPtr, data.Length)), "LRICB");
    }

    /// <summary>Write a full 16-byte LRP-CMAC.</summary>
    /// <param name="key">16-byte AES key.</param>
    /// <param name="index">Updated key index, 0 to 3.</param>
    /// <param name="data">Message of any length.</param>
    /// <param name="output">Exactly 16 bytes, disjoint from key and data. Unchanged on failure.</param>
    /// <exception cref="ArgumentException">A length or index is invalid.</exception>
    /// <exception cref="NotSupportedException">The native library lacks LRP.</exception>
    /// <exception cref="InvalidOperationException">AES failed.</exception>
    public static void Cmac(ReadOnlySpan<byte> key, uint index, ReadOnlySpan<byte> data,
        Span<byte> output)
    {
        NativeAbi.CheckAbi();
        fixed (byte* keyPtr = key, dataPtr = data, outputPtr = output)
            FfiStatus.Check(NativeCrypto.TC_FFI_lrp_cmac(new NativeBytes(keyPtr, key.Length),
                index, new NativeBytes(dataPtr, data.Length), new NativeBuffer(outputPtr, output.Length)),
                "LRP-CMAC");
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lrp_eval(NativeBytes key, uint index, NativeBytes input,
        nuint nibbles, uint finalize, NativeBuffer output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lrp_crypt(NativeBytes key, uint index, uint counter,
        uint direction, NativeBuffer data);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lrp_cmac(NativeBytes key, uint index, NativeBytes message,
        NativeBuffer output);
}
