// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Message protection shared by established SCP03 and SCP11 sessions. Protocol failures
/// throw <see cref="Scp03Exception"/> or <see cref="Scp11Exception"/>.</summary>
public abstract class ScpAesSession : IDisposable
{
    private protected SecureChannelSession state = null!;
    private readonly ScpAesOperations operations;

    private protected ScpAesSession(ScpAesOperations operations) => this.operations = operations;

    /// <summary>Wipe the session keys and invalidate the session.</summary>
    /// <remarks>Dispose the session to release its native allocation.</remarks>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    public void Abort() => state.Control(operations.Abort, $"{operations.Protocol} abort");

    /// <summary>After protecting a command, get the short APDU response limit including protection.
    /// Check the clear limit separately after verifying the response.</summary>
    /// <param name="clearNe">Maximum clear response data requested in bytes.</param>
    /// <returns>Short APDU response limit after adding protection.</returns>
    public int ResponseNe(int clearNe) => state.ResponseNe(clearNe, operations.ResponseNe);

    /// <summary>Wipe the native session buffer and release its storage.</summary>
    /// <remarks>Subsequent operations on the session throw <see cref="ObjectDisposedException"/>.</remarks>
    public void Dispose() => state.Dispose();

    /// <summary>Measure the output capacity for an operation in the current session state.</summary>
    /// <remarks>Unprotect operations may require room for padding that the native library removes
    /// before returning.</remarks>
    /// <param name="operation">The intended command or response operation.</param>
    /// <param name="inputLength">Number of bytes in the input body.</param>
    /// <param name="statusWord">Response status word for a response operation. Ignored for commands.</param>
    /// <returns>Required output capacity in bytes.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The input length is negative.</exception>
    public int MessageCapacity(SecureMessageOperation operation, int inputLength, ushort statusWord = 0) =>
        state.MessageCapacity(operation, inputLength, statusWord, operations.MessageCapacity);

    /// <summary>Protect a command body on the host.</summary>
    /// <remarks>Process the response before protecting the next command for exchanges that use
    /// response messaging.</remarks>
    /// <param name="header">Clear command header. CLA is updated on success.</param>
    /// <param name="input">Clear command body, excluding Le.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep
    /// it disjoint from the input.</param>
    /// <returns>Number of protected bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    public int ProtectCommand(ref ApduCommandHeader header, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessCommand(ref header, input, output, operations.ProtectCommand,
            $"{operations.Protocol} command protection");

    /// <summary>Authenticate and unwrap a received command body on the card.</summary>
    /// <remarks>Dispatch only after this call succeeds. Failed authentication can wipe the output
    /// buffer.</remarks>
    /// <param name="header">Received command header. CLA is updated on success.</param>
    /// <param name="input">Received command body, excluding Le.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep
    /// it disjoint from the input.</param>
    /// <returns>Number of authenticated clear bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    public int UnprotectCommand(ref ApduCommandHeader header, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessCommand(ref header, input, output, operations.UnprotectCommand,
            $"{operations.Protocol} command verification");

    /// <summary>Protect the response body on the card after authenticating a command.</summary>
    /// <param name="statusWord">Status word to send separately from the protected body.</param>
    /// <param name="input">Clear response body, excluding the status word.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep
    /// it disjoint from the input.</param>
    /// <returns>Number of protected bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    public int ProtectResponse(ushort statusWord, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessResponse(statusWord, input, output, operations.ProtectResponse,
            $"{operations.Protocol} response protection");

    /// <summary>Authenticate and unwrap the response body on the host.</summary>
    /// <remarks>Failed authentication can wipe the output buffer.</remarks>
    /// <param name="statusWord">Status word received separately from the protected body.</param>
    /// <param name="input">Received response body, excluding the status word.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep
    /// it disjoint from the input.</param>
    /// <returns>Number of authenticated clear bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    public int UnprotectResponse(ushort statusWord, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessResponse(statusWord, input, output, operations.UnprotectResponse,
            $"{operations.Protocol} response verification");
}

/// <summary>Native entry points of one protocol.</summary>
internal sealed record ScpAesOperations(string Protocol,
    SecureChannelSession.SessionOperation Abort,
    SecureChannelSession.ResponseNeOperation ResponseNe,
    SecureChannelSession.CapacityOperation MessageCapacity,
    SecureChannelSession.CommandOperation ProtectCommand,
    SecureChannelSession.CommandOperation UnprotectCommand,
    SecureChannelSession.ResponseOperation ProtectResponse,
    SecureChannelSession.ResponseOperation UnprotectResponse);
