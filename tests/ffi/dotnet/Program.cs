// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using OpenPhysical.TinyCrypto;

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
}

internal static unsafe class Program
{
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

        CheckScp03(enabled);
        CheckScp11(enabled);
        CheckDigest();
        CheckSignature(publicKey, digest, signature);
        OsdpSmoke.Run();
        ScpTdeaSmoke.Run();
        Console.WriteLine($".NET FFI smoke passed ({args[1]}).");
    }

    private static void CheckScp11(bool enabled)
    {
        byte[] generator = Convert.FromHexString(
            "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
        byte[] doubled = Convert.FromHexString(
            "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978" +
            "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1");
        byte[] one = new byte[32];
        byte[] two = new byte[32];
        one[^1] = 1;
        two[^1] = 2;
        Require(Scp11Session.SupportsKeyLength(16) == enabled, "Unexpected SCP11 availability.");
        var parameters = new Scp11Parameters(Scp11Variant.C, 0x11, 0x3c, 16);
        if (!enabled)
        {
            try
            {
                Scp11Session.PrepareHost(Scp11Curve.P256, parameters, generator);
                throw new InvalidOperationException("Disabled SCP11 prepared a command.");
            }
            catch (Scp11Exception error) when (error.Status == Unsupported)
            {
                return;
            }
        }

        try
        {
            Scp11Session.PrepareHost(Scp11Curve.P384, parameters, generator);
            throw new InvalidOperationException("SCP11 prepared a command using a mismatched point width.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid)
        {
        }

        var handshake = Scp11Session.PrepareHost(Scp11Curve.P256, parameters, generator);
        int required = Scp11Session.CardReplySize(
            Scp11Curve.P256, parameters.KeyVersion, handshake.CommandData);
        Require(required == 86, "Unexpected SCP11 P-256 reply size.");
        Span<byte> reply = stackalloc byte[required];
        int calls = 0;
        Scp11Session cardForAuthorization = null;
        using var card = Scp11Session.CardReply(Scp11Curve.P256, parameters.KeyVersion,
            handshake.CommandData, doubled, one, ReadOnlySpan<byte>.Empty, generator,
            reply, out int replyLength, (header, body) =>
            {
                ++calls;
                if (body.SequenceEqual("deny"u8))
                {
                    cardForAuthorization.ProtectResponse(0x9000, ReadOnlySpan<byte>.Empty,
                        Span<byte>.Empty);
                    throw new Exception("SCP11 reentry unexpectedly succeeded.");
                }
                return header.Ins == 0xca && body.SequenceEqual("query"u8);
            });
        cardForAuthorization = card;
        using var host = handshake.Confirm(reply[..replyLength], 0x9000, generator, two, one);
        var header = new ApduCommandHeader(0x80, 0xca, 1, 2);
        Span<byte> wire = stackalloc byte[40];
        Span<byte> output = stackalloc byte[40];
        int requiredCommand = host.MessageCapacity(SecureMessageOperation.ProtectCommand, 5);
        int length = host.ProtectCommand(ref header, "query"u8, wire[..requiredCommand]);
        Require(length == requiredCommand, "SCP11 command sizing did not match the protected command.");
        // The delegate must stay live after the card reply initializer returns.
        GC.Collect();
        int requiredClear = card.MessageCapacity(SecureMessageOperation.UnprotectCommand, length);
        Require(card.UnprotectCommand(ref header, wire[..length], output[..requiredClear]) == 5 &&
                output[..5].SequenceEqual("query"u8), "Unexpected SCP11 command.");
        length = card.ProtectResponse(0x9000, "answer"u8, wire);
        Require(host.UnprotectResponse(0x9000, wire[..length], output) == 6 &&
                output[..6].SequenceEqual("answer"u8), "Unexpected SCP11 response.");
        length = host.ProtectCommand(ref header, "deny"u8, wire);
        try
        {
            card.UnprotectCommand(ref header, wire[..length], output);
            throw new InvalidOperationException("SCP11 policy accepted a denied command.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid)
        {
            Require(error.InnerException?.GetType() == typeof(InvalidOperationException) &&
                    error.InnerException.Message == "Cannot reenter an SCP11 session during authorization.",
                "SCP11 did not report the authorization reentry error.");
        }
        Require(calls == 2, "SCP11 policy missed a command.");
        host.Abort();
        try
        {
            host.ProtectCommand(ref header, "denied"u8, wire);
            throw new InvalidOperationException("Aborted SCP11 session accepted a command.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid)
        {
        }
        card.Dispose();
        try
        {
            card.ProtectResponse(0x9000, "denied"u8, wire);
            throw new InvalidOperationException("Disposed SCP11 session accepted a call.");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static void CheckScp03(bool enabled)
    {
        byte[] key = Convert.FromHexString("404142434445464748494a4b4c4d4e4f");
        byte[] hostChallenge = Convert.FromHexString("0102030405060708");
        byte[] cardChallenge = Convert.FromHexString("1112131415161718");
        Require(Scp03Session.SupportsKeyLength(key.Length) == enabled,
            "Unexpected SCP03 availability.");
        var configuration = new Scp03Configuration(0x70, key, key);
        if (!enabled)
        {
            try
            {
                using var unavailable = Scp03Session.BeginHost(configuration, hostChallenge,
                    cardChallenge, new byte[8]);
                throw new InvalidOperationException("Disabled SCP03 initialized.");
            }
            catch (Scp03Exception error) when (error.Status == Unsupported)
            {
                return;
            }
        }

        Span<byte> protectedData = stackalloc byte[64];
        Span<byte> clearData = stackalloc byte[64];
        using var card = Scp03Session.BeginCard(
            configuration, hostChallenge, cardChallenge, clearData, out int cryptogramLength);
        using var host = Scp03Session.BeginHost(
            configuration, hostChallenge, cardChallenge, clearData[..cryptogramLength]);
        int count = host.WriteExternalAuthentication(0x84, 0x03, protectedData);
        card.AcceptExternalAuthentication(new(0x84, 0x82, 0x03, 0), protectedData[..count]);
        host.FinishExternalAuthentication(0x9000);
        host.BeginRmac(0x30);
        card.BeginRmac(0x30);

        var header = new ApduCommandHeader(0x80, 0xca, 0x01, 0x02);
        var securedHeader = header;
        try
        {
            host.ProtectCommand(ref securedHeader, "command"u8, protectedData[..1]);
            throw new InvalidOperationException("SCP03 accepted a short output buffer.");
        }
        catch (Scp03Exception error) when (error.Status == Limit)
        {
            Require(securedHeader == header, "Failed SCP03 protection changed the command header.");
        }
        count = host.ProtectCommand(ref securedHeader, "command"u8, protectedData);
        int length = card.UnprotectCommand(ref securedHeader, protectedData[..count], clearData);
        Require(securedHeader == header && clearData[..length].SequenceEqual("command"u8),
            "Unexpected SCP03 command.");
        count = card.ProtectResponse(0x9000, "response"u8, protectedData);
        length = host.UnprotectResponse(0x9000, protectedData[..count], clearData);
        Require(clearData[..length].SequenceEqual("response"u8), "Unexpected SCP03 response.");

        host.EndRmac();
        card.EndRmac();
        host.Abort();
        try
        {
            host.BeginRmac(0x30);
            throw new InvalidOperationException("Aborted SCP03 session accepted R-MAC.");
        }
        catch (Scp03Exception error) when (error.Status == Invalid)
        {
        }
        host.Dispose();
        try
        {
            host.ProtectCommand(ref securedHeader, "command"u8, protectedData);
            throw new InvalidOperationException("Disposed SCP03 session accepted a call.");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static void CheckDigest()
    {
        Require(Digest.GetSize(DigestAlgorithm.Sha256) == 32, "Unexpected SHA-256 digest size.");
        byte[] output = new byte[33];
        output[^1] = 0xa5;
        byte[] expected = Convert.FromHexString(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        Require(Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, output) == 32 &&
                output.AsSpan(0, 32).SequenceEqual(expected) && output[^1] == 0xa5,
            "SHA-256 did not write exactly the known digest.");
        try
        {
            Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, output.AsSpan(0, 31));
            throw new InvalidOperationException("SHA-256 accepted a short output buffer.");
        }
        catch (ArgumentException)
        {
            Require(output.AsSpan(0, 32).SequenceEqual(expected),
                "The failed digest changed the output buffer.");
        }
    }

    private static void CheckSignature(byte[] publicKey, byte[] digest, byte[] signature)
    {
        Require(Ecdsa.VerifyDigest(EcdsaCurve.P256, publicKey, digest, signature),
            "The P-256 fixture signature did not verify.");
        signature[^1] ^= 1;
        Require(!Ecdsa.VerifyDigest(EcdsaCurve.P256, publicKey, digest, signature),
            "P-256 verification accepted a changed signature.");
        Require(!Ecdsa.VerifyDigest(EcdsaCurve.P256, publicKey.AsSpan(1), digest, signature),
            "P-256 verification accepted a malformed public key.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
