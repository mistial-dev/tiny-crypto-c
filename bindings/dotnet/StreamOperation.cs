// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Threading;

namespace OpenPhysical.TinyCryptoNet;

// One instance serves one call at a time. A callback can call back directly or wait for a worker,
// so both kinds of overlap are rejected before the native workspace is read, changed or disposed.
// Blocking here would deadlock the second kind.
internal readonly ref struct StreamOperation
{
    private readonly object target;

    internal StreamOperation(object target)
    {
        if (Monitor.IsEntered(target) || !Monitor.TryEnter(target))
            throw new InvalidOperationException(
                "This object is in use. Calls on one instance must not overlap or reenter it.");
        this.target = target;
    }

    public void Dispose() => Monitor.Exit(target);
}
