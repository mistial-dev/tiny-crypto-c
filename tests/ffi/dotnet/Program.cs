// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Workspace
{
    internal void* Data;
    internal nuint Capacity;
}

internal static unsafe partial class Native
{
    internal const string Library = "tiny-crypto-c-ffi";

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_abi_version();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_workspace_layout_matches(nuint size, nuint capacityOffset);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_digest_size(uint algorithm);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_digest(
        uint algorithm, byte* data, nuint size, byte* output, nuint capacity);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ecdsa_workspace_size(uint curve);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ecdsa_workspace_alignment(uint curve);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_ecdsa_verify(
        uint curve, byte* publicKey, nuint publicKeySize, byte* digest, nuint digestSize,
        byte* signature, nuint signatureSize, Workspace* workspace);
}

internal static unsafe class Program
{
    private const uint Sha256 = 3;
    private const uint P256 = 256;
    private const int Ok = 0;
    private const int Limit = 2;
    private const int Unsupported = 3;
    private const int Invalid = 4;

    private static void Main(string[] args)
    {
        Require(args.Length == 5 && Path.IsPathFullyQualified(args[0]) &&
                (args[1] is "enabled" or "disabled"),
            "Expected an absolute library path, enabled|disabled, public key, digest, and signature.");
        bool enabled = args[1] == "enabled";
        byte[] publicKey = Convert.FromHexString(args[2]);
        byte[] digest = Convert.FromHexString(args[3]);
        byte[] signature = Convert.FromHexString(args[4]);
        Require(publicKey.Length == 65 && digest.Length == 32 && signature.Length == 64,
            "Expected an uncompressed P-256 public key, SHA-256 digest, and raw P-256 signature.");

        nint library = NativeLibrary.Load(args[0]);
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly,
            (name, _, _) => name == Native.Library ? library : 0);

        Require(Native.TC_FFI_abi_version() == 1, "Unexpected ABI version.");
        nuint workspaceSize = (nuint)sizeof(Workspace);
        nuint capacityOffset = (nuint)Marshal.OffsetOf<Workspace>(nameof(Workspace.Capacity));
        Require(Native.TC_FFI_workspace_layout_matches(workspaceSize, capacityOffset) == 1,
            "Native workspace layout differs from the .NET declaration.");
        Require(Native.TC_FFI_workspace_layout_matches(workspaceSize, capacityOffset + 1) == 0,
            "Native layout check accepted the wrong capacity offset.");

        CheckDigest(enabled);
        CheckSignature(enabled, publicKey, digest, signature);
        Console.WriteLine($".NET FFI smoke passed ({args[1]}).");
    }

    private static void CheckDigest(bool enabled)
    {
        Require(Native.TC_FFI_digest_size(Sha256) == (enabled ? 32u : 0u),
            "Unexpected SHA-256 digest size.");
        Span<byte> output = stackalloc byte[32];
        fixed (byte* data = "abc"u8)
        fixed (byte* result = output)
        {
            int status = Native.TC_FFI_digest(Sha256, data, 3, result, (nuint)output.Length);
            RequireStatus(status, enabled ? Ok : Unsupported, "SHA-256 digest");
            if (!enabled)
                return;
            byte[] expected = Convert.FromHexString(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
            Require(output.SequenceEqual(expected), "SHA-256 digest differs from the known answer.");
            RequireStatus(Native.TC_FFI_digest(Sha256, data, 3, result, 31), Limit,
                "SHA-256 digest with a short output buffer");
            Require(output.SequenceEqual(expected), "The failed digest changed the output buffer.");
        }
    }

    private static void CheckSignature(bool enabled, byte[] publicKey, byte[] digest, byte[] signature)
    {
        nuint size = Native.TC_FFI_ecdsa_workspace_size(P256);
        nuint alignment = Native.TC_FFI_ecdsa_workspace_alignment(P256);
        if (!enabled)
        {
            Require(size == 0 && alignment == 0, "Unsupported P-256 reported workspace requirements.");
            ulong scratch = 0;
            Workspace disabledWorkspace = new() { Data = &scratch, Capacity = sizeof(ulong) };
            RequireStatus(Verify(publicKey, digest, signature, &disabledWorkspace), Unsupported,
                "P-256 signature verification");
            return;
        }

        Require(size != 0 && alignment != 0 && (alignment & (alignment - 1)) == 0,
            "Invalid P-256 workspace size or alignment.");
        Workspace workspace = new() { Data = NativeMemory.AlignedAlloc(size, alignment), Capacity = size };
        try
        {
            RequireStatus(Verify(publicKey, digest, signature, &workspace), Ok,
                "P-256 signature verification");
            signature[^1] ^= 1;
            RequireStatus(Verify(publicKey, digest, signature, &workspace), Invalid,
                "P-256 verification with a changed signature");
        }
        finally
        {
            NativeMemory.AlignedFree(workspace.Data);
        }
    }

    private static int Verify(byte[] publicKey, byte[] digest, byte[] signature, Workspace* workspace)
    {
        fixed (byte* key = publicKey)
        fixed (byte* hash = digest)
        fixed (byte* sig = signature)
        {
            return Native.TC_FFI_ecdsa_verify(P256, key, (nuint)publicKey.Length,
                hash, (nuint)digest.Length, sig, (nuint)signature.Length, workspace);
        }
    }

    private static void RequireStatus(int actual, int expected, string operation) =>
        Require(actual == expected, $"{operation} returned {actual}, expected {expected}.");

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
