// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Unauthenticated cipher modes. DES modes also accept enabled TDEA widths.</summary>
public enum BlockCipherMode : uint
{
    /// <summary>One AES block using the build's fixed key width.</summary>
    AesEcb = HostConstants.AesEcb,
    /// <summary>Unpadded AES-CBC using the build's fixed key width.</summary>
    AesCbc = HostConstants.AesCbc,
    /// <summary>AES counter mode.</summary>
    AesCtr = HostConstants.AesCtr,
    /// <summary>AES output feedback.</summary>
    AesOfb = HostConstants.AesOfb,
    /// <summary>One AES block with runtime key-width selection.</summary>
    AesDynamicBlock = HostConstants.AesDynamicBlock,
    /// <summary>Unpadded AES-CBC with runtime key-width selection.</summary>
    AesDynamicCbc = HostConstants.AesDynamicCbc,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesEcb = HostConstants.DesEcb,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesCbc = HostConstants.DesCbc,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesCbcInverse = HostConstants.DesCbcInverse,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesCtr = HostConstants.DesCtr,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesOfb = HostConstants.DesOfb,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesCfb1 = HostConstants.DesCfb1,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesCfb8 = HostConstants.DesCfb8,
    /// <summary>Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.</summary>
    [Obsolete("Deprecated: TDEA is disallowed for new encryption and kept for legacy processing.", DiagnosticId = "TCDEP003")]
    DesCfb64 = HostConstants.DesCfb64,
    /// <summary>Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms.</summary>
    [Obsolete("Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms.", DiagnosticId = "TCDEP004")]
    BlowfishEcb = HostConstants.BlowfishEcb,
    /// <summary>Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms.</summary>
    [Obsolete("Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms.", DiagnosticId = "TCDEP004")]
    BlowfishCbc = HostConstants.BlowfishCbc,
}

/// <summary>Direction selected for the lifetime of a cipher.</summary>
public enum CipherDirection : uint
{
    /// <summary>Transform plaintext to ciphertext.</summary>
    Encrypt = HostConstants.Encrypt,
    /// <summary>Transform ciphertext to plaintext.</summary>
    Decrypt = HostConstants.Decrypt,
}

/// <summary>Transform caller-owned bytes in place with a private native key schedule.</summary>
/// <remarks>
/// These primitives provide no authentication. Prefer authenticated encryption for new designs
/// and reserve DES and TDEA for legacy interoperability. Use one instance per ordered stream.
/// Dispose the cipher to wipe its key schedule. The caller owns and clears the original key.
/// </remarks>
public sealed unsafe class Cipher : IDisposable
{
    private readonly IncrementalState state;

    private static nuint WorkspaceSize(BlockCipherMode mode, CipherDirection direction, int keyLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(keyLength);
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_cipher_workspace_size(mode, direction, (nuint)keyLength);
    }

    /// <summary>Check support for the mode, direction and key length in bytes.</summary>
    /// <param name="mode">Cipher and feedback mode for the entire stream.</param>
    /// <param name="direction">Encrypt or decrypt for the lifetime of the instance.</param>
    /// <param name="keyLength">Key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The key length is negative.</exception>
    public static bool IsAvailable(BlockCipherMode mode, CipherDirection direction, int keyLength) =>
        WorkspaceSize(mode, direction, keyLength) != 0;

    /// <summary>
    /// Borrow the key for initialization. Call <see cref="SetIv"/> before processing data
    /// in all modes except ECB and AesDynamicBlock.
    /// </summary>
    /// <param name="mode">Cipher and feedback mode for the entire stream.</param>
    /// <param name="direction">Encrypt or decrypt for the lifetime of the instance.</param>
    /// <param name="key">Key bytes copied into the private schedule during initialization.</param>
    /// <exception cref="NotSupportedException">The mode, direction or key width is unavailable.</exception>
    public Cipher(BlockCipherMode mode, CipherDirection direction, ReadOnlySpan<byte> key)
    {
        state = IncrementalState.Create((mode, direction), fixedSize: null,
            WorkspaceSize(mode, direction, key.Length), key,
            static (config, keyBytes, ws) => NativeCrypto.TC_FFI_cipher_init(
                config.mode, config.direction, keyBytes, ws),
            finish: null, NativeCrypto.TC_FFI_cipher_clear);
    }

    /// <summary>
    /// Begin a message with a 16-byte AES or 8-byte DES/TDEA IV. For encryption, use
    /// unpredictable CBC and CFB IVs, unique OFB IVs and nonoverlapping CTR counter
    /// ranges under each key (NIST SP 800-38A Appendices B and C).
    /// </summary>
    /// <param name="iv">One full block. For CTR, supply the initial counter block.</param>
    /// <exception cref="ArgumentException">The mode rejects IVs or the IV length is wrong.</exception>
    public void SetIv(ReadOnlySpan<byte> iv) => state.Process(iv, NativeCrypto.TC_FFI_cipher_set_iv);

    /// <summary>
    /// Transform all bytes in place. ECB and AesDynamicBlock require one block. CBC requires
    /// whole blocks and supplies no padding. A partial CFB64 segment ends the message.
    /// </summary>
    /// <param name="data">Writable input. The result replaces the input in place.</param>
    /// <exception cref="ArgumentException">The native operation rejected the input.</exception>
    /// <exception cref="InvalidOperationException">The IV or counter is missing or exhausted.</exception>
    public void Update(Span<byte> data) => state.Transform(data, null, Transform);

    /// <summary>
    /// Transform the first bitLength bits in place with DesCfb1, most significant bit first.
    /// Remaining bits and bytes stay unchanged.
    /// </summary>
    /// <param name="data">Writable bytes containing the input bits.</param>
    /// <param name="bitLength">
    /// Number of leading bits to transform, counting from the most significant bit.
    /// </param>
    /// <exception cref="ArgumentException">The mode or bit count is invalid.</exception>
    /// <exception cref="InvalidOperationException">The IV is missing.</exception>
    public void UpdateBits(Span<byte> data, int bitLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bitLength);
        state.Transform(data, (nuint)bitLength, Transform);
    }

    private static int Transform(NativeWorkspace* workspace, NativeBuffer data, nuint? bits) =>
        bits.HasValue ? NativeCrypto.TC_FFI_cipher_update_bits(workspace, data, bits.Value)
                      : NativeCrypto.TC_FFI_cipher_update(workspace, data);

    /// <summary>Wipe key and message state. Repeated calls are safe.</summary>
    public void Dispose() => state.Dispose();
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_cipher_workspace_size(BlockCipherMode mode,
        CipherDirection direction, nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cipher_init(BlockCipherMode mode, CipherDirection direction,
        NativeBytes key, NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cipher_set_iv(NativeWorkspace* workspace, NativeBytes iv);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cipher_update(NativeWorkspace* workspace, NativeBuffer data);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cipher_update_bits(NativeWorkspace* workspace, NativeBuffer data, nuint bitLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cipher_clear(NativeWorkspace* workspace);
}
