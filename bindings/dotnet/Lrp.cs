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
    public static void Evaluate(ReadOnlySpan<byte> key, uint index, ReadOnlySpan<byte> input,
        int nibbles, bool finalize, Span<byte> output)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(nibbles);
        NativeAbi.CheckAbi();
        fixed (byte* keyPtr = key, inputPtr = input, outputPtr = output)
            FfiStatus.Check(NativeCrypto.TC_FFI_lrp_eval(new NativeBytes(keyPtr, key.Length), index,
                new NativeBytes(inputPtr, input.Length), (nuint)nibbles, finalize ? 1u : 0u,
                outputPtr, (nuint)output.Length), "LRP evaluation");
    }

    /// <summary>Transform whole blocks in place, starting at the supplied counter.</summary>
    public static void Crypt(ReadOnlySpan<byte> key, uint index, uint counter,
        CipherDirection direction, Span<byte> data)
    {
        NativeAbi.CheckAbi();
        fixed (byte* keyPtr = key, dataPtr = data)
            FfiStatus.Check(NativeCrypto.TC_FFI_lrp_crypt(new NativeBytes(keyPtr, key.Length),
                index, counter, (uint)direction, dataPtr, (nuint)data.Length), "LRICB");
    }

    /// <summary>Write a full 16-byte LRP-CMAC.</summary>
    public static void Cmac(ReadOnlySpan<byte> key, uint index, ReadOnlySpan<byte> data,
        Span<byte> output)
    {
        NativeAbi.CheckAbi();
        fixed (byte* keyPtr = key, dataPtr = data, outputPtr = output)
            FfiStatus.Check(NativeCrypto.TC_FFI_lrp_cmac(new NativeBytes(keyPtr, key.Length),
                index, new NativeBytes(dataPtr, data.Length), outputPtr, (nuint)output.Length),
                "LRP-CMAC");
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lrp_eval(NativeBytes key, uint index, NativeBytes input,
        nuint nibbles, uint finalize, byte* output, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lrp_crypt(NativeBytes key, uint index, uint counter,
        uint direction, byte* data, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lrp_cmac(NativeBytes key, uint index, NativeBytes message,
        byte* output, nuint capacity);
}
