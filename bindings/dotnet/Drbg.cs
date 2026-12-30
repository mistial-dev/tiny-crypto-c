// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>SP 800-90A generation mechanism.</summary>
public enum DrbgMechanism : uint
{
    /// <summary>Hash_DRBG.</summary>
    Hash = HostConstants.DrbgHash,
    /// <summary>HMAC_DRBG.</summary>
    Hmac = HostConstants.DrbgHmac,
    /// <summary>CTR_DRBG with AES.</summary>
    Ctr = HostConstants.DrbgCtr,
}

/// <summary>Supply fresh entropy synchronously to the generator.</summary>
/// <param name="output">Caller-owned destination. Fill it synchronously without retaining a reference.</param>
/// <returns>Number of bytes filled. A short result signals entropy failure.</returns>
public delegate int DrbgEntropy(Span<byte> output);

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Entropy
{
    internal delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> Fill;
    internal nint Context;

    // Raise what a custom provider threw before the caller maps the native status. An exception
    // that replaces it in a finally block is lost when no handler matches the status exception.
    internal readonly int Returned(int status)
    {
        if (Context != 0)
            ((CallbackContext<DrbgEntropy>)GCHandle.FromIntPtr(Context).Target!).Guard.ThrowPending();
        return status;
    }
}

/// <summary>A deterministic random bit generator. Dispose it to wipe the state.</summary>
/// <remarks>Calls on one generator must not overlap. An overlapping or reentrant call throws
/// InvalidOperationException.</remarks>
public sealed unsafe class Drbg : IDisposable
{
    private readonly NativeWorkspaceStorage state;
    private readonly DrbgEntropy? provider;
    private readonly object gate = new();

    /// <summary>
    /// Create a generator. Defaults are SHA-256 for Hash or HMAC and AES-256 with derivation for CTR.
    /// </summary>
    /// <param name="mechanism">DRBG construction used for the lifetime of the generator.</param>
    /// <param name="digest">Digest for Hash or HMAC mode. Null uses the default.</param>
    /// <param name="aesKeyBytes">AES key size in bytes for CTR mode.</param>
    /// <param name="derivationFunction">Use the CTR derivation function when enabled.</param>
    /// <param name="predictionResistance">Allow requests to draw fresh entropy before generation.</param>
    /// <param name="entropyBytes">Entropy bytes per request. Zero selects the native default.</param>
    /// <param name="reseedInterval">
    /// Maximum generation requests between reseeds. Zero uses the native default.
    /// </param>
    /// <param name="nonce">Instantiation nonce. Leave empty for automatic selection.</param>
    /// <param name="personalization">Optional application-specific instantiation string.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    /// <exception cref="ArgumentException">
    /// The settings are incompatible with the selected DRBG mechanism.
    /// </exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    public Drbg(DrbgMechanism mechanism = DrbgMechanism.Hmac, DigestAlgorithm? digest = null,
        byte? aesKeyBytes = null, bool? derivationFunction = null, bool predictionResistance = false,
        nuint entropyBytes = 0, ulong reseedInterval = 0, ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> personalization = default, DrbgEntropy? entropy = null)
    {
        bool ctr = mechanism == DrbgMechanism.Ctr;
        if (ctr ? digest.HasValue : aesKeyBytes.HasValue || derivationFunction.HasValue)
            throw new ArgumentException("The supplied settings do not apply to the DRBG mechanism.");
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_drbg_size(), alignment = NativeCrypto.TC_FFI_drbg_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("DRBG unavailable in this build.");
        provider = entropy;
        state = new NativeWorkspaceStorage(size, alignment);
        try
        {
            using var source = new Source(provider);
            Entropy descriptor = source.Descriptor;
            NativeWorkspace storage = state.View();
            fixed (byte* n = nonce, p = personalization)
            {
                Check(descriptor.Returned(NativeCrypto.TC_FFI_drbg_instantiate(&storage, &descriptor, (uint)mechanism,
                    ctr ? 0u : (uint)(digest ?? DigestAlgorithm.Sha256),
                    ctr ? aesKeyBytes ?? (byte)32 : (byte)0,
                    (byte)(ctr && (derivationFunction ?? true) ? 1 : 0),
                    (byte)(predictionResistance ? 1 : 0), entropyBytes, reseedInterval,
                    new NativeBytes(n, nonce.Length), new NativeBytes(p, personalization.Length))));
            }
            GC.KeepAlive(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    // Root a custom provider only while C can invoke it.
    internal readonly ref struct Source
    {
        private readonly CallbackContext<DrbgEntropy>? context;
        private readonly GCHandle handle;

        internal Source(DrbgEntropy? provider)
        {
            context = provider == null ? null : new(provider);
            handle = context == null ? default : GCHandle.Alloc(context);
        }

        internal Entropy Descriptor => new() { Fill = &GetEntropy, Context = GCHandle.ToIntPtr(handle) };

        public void Dispose()
        {
            if (handle.IsAllocated) handle.Free();
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int GetEntropy(nint context, byte* output, nuint length)
    {
        CallbackContext<DrbgEntropy>? custom = null;
        try
        {
            Span<byte> bytes = new(output, checked((int)length));
            if (context == 0)
                RandomNumberGenerator.Fill(bytes);
            else
            {
                custom = (CallbackContext<DrbgEntropy>)GCHandle.FromIntPtr(context).Target!;
                if (custom.Invoke(bytes) != bytes.Length)
                    return FfiStatus.Entropy;
            }
            return FfiStatus.Ok;
        }
        catch (Exception error)
        {
            custom?.Guard.Capture(error);
            return FfiStatus.Entropy;
        }
    }

    private static void Check(int status)
    {
        if (status is FfiStatus.Entropy or FfiStatus.Error)
            throw new CryptographicException("DRBG generation or entropy acquisition failed.");
        FfiStatus.Check(status, "DRBG");
    }

    /// <summary>Refresh the state with new entropy and optional additional input.</summary>
    /// <param name="additional">Optional input mixed into the current state.</param>
    /// <exception cref="ObjectDisposedException">The generator has been disposed.</exception>
    /// <exception cref="InvalidOperationException">An entropy callback reentered this generator.</exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    public void Reseed(ReadOnlySpan<byte> additional = default) =>
        Run(Operation.Reseed, default, additional, false);

    /// <summary>Generate up to 65,536 bytes. Enable prediction resistance at construction to request fresh entropy here.</summary>
    /// <param name="output">Writable span to fill with generated bytes.</param>
    /// <param name="additional">Optional input mixed into the current state.</param>
    /// <param name="predictionResistance">
    /// Request fresh entropy for this call when enabled at construction.
    /// </param>
    /// <exception cref="ObjectDisposedException">The generator has been disposed.</exception>
    /// <exception cref="InvalidOperationException">An entropy callback reentered this generator.</exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The request exceeds 65,536 bytes.</exception>
    public void Generate(Span<byte> output, ReadOnlySpan<byte> additional = default,
        bool predictionResistance = false)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(output.Length,
            NativeConstants.DrbgMaxRequestBytes, nameof(output));
        Run(Operation.Generate, output, additional, predictionResistance);
    }

    /// <summary>Fill the destination, splitting long requests without forcing a reseed.</summary>
    /// <param name="output">Writable span to fill with generated bytes.</param>
    /// <exception cref="ObjectDisposedException">The generator has been disposed.</exception>
    /// <exception cref="InvalidOperationException">An entropy callback reentered this generator.</exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    public void Fill(Span<byte> output) => Run(Operation.Fill, output, default, false);

    private enum Operation { Reseed, Generate, Fill }

    private void Run(Operation operation, Span<byte> output, ReadOnlySpan<byte> additional, bool prediction)
    {
        using (new StreamOperation(gate))
        {
            ObjectDisposedException.ThrowIf(state.IsClosed, this);
            try
            {
                using var source = new Source(provider);
                Entropy descriptor = source.Descriptor;
                NativeWorkspace storage = state.View();
                fixed (byte* data = output, input = additional)
                {
                    NativeWorkspace destination = new(data, output.Length);
                    NativeBytes extra = new(input, additional.Length);
                    Check(operation switch
                    {
                        Operation.Reseed => descriptor.Returned(NativeCrypto.TC_FFI_drbg_reseed(&storage, &descriptor, extra)),
                        Operation.Generate => descriptor.Returned(NativeCrypto.TC_FFI_drbg_generate(&storage, &descriptor,
                            destination, (byte)(prediction ? 1 : 0), extra)),
                        _ => descriptor.Returned(NativeCrypto.TC_FFI_drbg_random(&storage, &descriptor, destination))
                    });
                }
            }
            finally
            {
                GC.KeepAlive(state);
            }
        }
    }

    /// <summary>Clear and release the generator. Repeated calls are harmless.</summary>
    /// <exception cref="InvalidOperationException">A callback is using the generator.</exception>
    public void Dispose()
    {
        using (new StreamOperation(gate))
        {
            if (state.IsClosed) return;
            NativeWorkspace storage = state.View();
            try { Check(NativeCrypto.TC_FFI_drbg_clear(&storage)); }
            finally { state.Dispose(); }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_drbg_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_drbg_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_instantiate(NativeWorkspace* state, Entropy* entropy,
        uint mechanism, uint hash, byte aesKeyBytes, byte derivationFunction, byte predictionResistance,
        nuint entropyBytes, ulong reseedInterval, NativeBytes nonce, NativeBytes personalization);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_reseed(NativeWorkspace* state, Entropy* entropy,
        NativeBytes additional);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_generate(NativeWorkspace* state, Entropy* entropy,
        NativeWorkspace output, byte predictionResistance, NativeBytes additional);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_random(NativeWorkspace* state, Entropy* entropy,
        NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_clear(NativeWorkspace* state);
}
