// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Select the native library file. The package ships managed code, so an application that
/// keeps the library outside the runtime's search path names it here.</summary>
public static class NativeLibraryLocation
{
    private static readonly object gate = new();
    private static nint library;

    /// <summary>Load the trusted library at an absolute path and use it for every call. Call once,
    /// before any other member of this assembly.</summary>
    /// <param name="path">Absolute path of the tiny-crypto-c host library.</param>
    /// <exception cref="ArgumentException">The path is relative.</exception>
    /// <exception cref="DllNotFoundException">The loader cannot open the library.</exception>
    /// <exception cref="InvalidOperationException">A library was already selected or loaded.</exception>
    public static void Use(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("Expected an absolute library path.", nameof(path));
        lock (gate)
        {
            if (library != 0)
                throw new InvalidOperationException("The native library is already selected.");
            nint loaded = NativeLibrary.Load(path);
            try
            {
                NativeLibrary.SetDllImportResolver(typeof(NativeLibraryLocation).Assembly, Resolve);
            }
            catch
            {
                NativeLibrary.Free(loaded);
                throw;
            }
            library = loaded;
        }
    }

    private static nint Resolve(string name, Assembly assembly, DllImportSearchPath? paths) =>
        name == NativeAbi.Library ? library : 0;
}
