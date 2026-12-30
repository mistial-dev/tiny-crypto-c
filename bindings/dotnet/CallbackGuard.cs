// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.ExceptionServices;

namespace OpenPhysical.TinyCryptoNet;

// An exception cannot cross the native frames. Each callback captures it here and returns a failure
// status. The managed caller raises it again, unchanged, after the native call returns.
internal sealed class CallbackGuard
{
    private ExceptionDispatchInfo? pending;

    internal void Capture(Exception error) => pending = ExceptionDispatchInfo.Capture(error);

    internal void ThrowPending()
    {
        var captured = pending;
        pending = null;
        captured?.Throw();
    }
}

// The target of a native callback context.
internal sealed class CallbackContext<T>(T callback) where T : Delegate
{
    internal readonly T Invoke = callback;
    internal readonly CallbackGuard Guard = new();
}
