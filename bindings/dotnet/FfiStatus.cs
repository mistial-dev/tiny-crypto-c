// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;

namespace OpenPhysical.TinyCryptoNet;

// P/Invoke returns int32_t. Keep the values in sync with tiny_crypto/ffi.h.
internal static class FfiStatus
{
    internal const int Ok = HostConstants.Ok;
    internal const int Argument = HostConstants.Argument;
    internal const int Limit = HostConstants.Limit;
    internal const int Unsupported = HostConstants.Unsupported;
    internal const int Invalid = HostConstants.Invalid;
    internal const int Error = HostConstants.Error;
    internal const int State = HostConstants.State;
    internal const int Auth = HostConstants.Auth;
    internal const int Io = HostConstants.Io;
    internal const int End = HostConstants.End;
    internal const int More = HostConstants.More;
    internal const int InProgress = HostConstants.InProgress;
    internal const int Cancelled = HostConstants.Cancelled;
    internal const int CardStatus = HostConstants.CardStatus;
    internal const int Refused = HostConstants.Refused;
    internal const int Entropy = HostConstants.Entropy;
    internal const int Revoked = HostConstants.Revoked;
    internal const int Unavailable = HostConstants.Unavailable;
    internal const int Stale = HostConstants.Stale;
    internal const int ChecksumMismatch = HostConstants.ChecksumMismatch;
    internal const int SinkError = HostConstants.SinkError;
    internal const int SourceError = HostConstants.SourceError;
    internal const int RevocationUnknown = HostConstants.RevocationUnknown;

    internal static Exception Failure(int status, string operation, bool outputLimit = false) => status switch
    {
        Argument => new ArgumentException($"Invalid {operation} arguments or overlapping buffers."),
        Limit when outputLimit => new ArgumentException($"{operation} destination is too short."),
        Limit => new OverflowException($"{operation} resource limit exceeded."),
        Unsupported => new NotSupportedException($"{operation} unavailable in this build."),
        State => new InvalidOperationException($"{operation} is unavailable in the current state."),
        Entropy => new InvalidOperationException($"{operation} entropy source failed."),
        _ => new InvalidOperationException($"{operation} failed with native status {status}.")
    };

    // Reject a short destination here, so OverflowException keeps meaning an exhausted limit.
    internal static void RequireRoom(int available, int required, string parameter)
    {
        if (available < required)
            throw new ArgumentException($"The destination needs {required} bytes.", parameter);
    }

    // Secure channels raise the library's standard types for caller mistakes and limits, and their
    // own type for protocol and card outcomes.
    internal static Exception ChannelFailure(int status, string operation,
        Func<string, int, Exception> protocolError) => status is Argument or Unsupported or Limit
            ? Failure(status, operation)
            : protocolError(operation, status);

    internal static void Check(int status, string operation, bool outputLimit = false)
    {
        if (status != Ok)
            throw Failure(status, operation, outputLimit);
    }

    // Try operations return false only for a rejected input or mismatch.
    internal static bool TryResult(int status, string operation, bool outputLimit = false)
    {
        if (status == Invalid)
            return false;
        Check(status, operation, outputLimit);
        return true;
    }

    internal static void CheckEncoding(int status, string operation, bool outputLimit = false)
    {
        if (status is Invalid or More)
            throw new ArgumentException($"Invalid or incomplete {operation} encoding.");
        Check(status, operation, outputLimit);
    }
}
