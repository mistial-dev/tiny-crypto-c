// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
// Derive a record key with HKDF, then seal and open one record with AES-GCM.
//     dotnet run -- /absolute/path/to/libtiny-crypto-c-ffi.so
using System;
using System.Security.Cryptography;
using System.Text;
using OpenPhysical.TinyCryptoNet;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: ProtectRecord LIBRARY");
    return 2;
}
byte[] master = RandomNumberGenerator.GetBytes(32); // Load a provisioned key in an application.
byte[] key = new byte[16];
try
{
    NativeLibraryLocation.Use(args[0]);
    byte[] header = "record 1"u8.ToArray();
    byte[] nonce = RandomNumberGenerator.GetBytes(12); // Unique for every message under one key.
    byte[] plaintext = "door 4 opened"u8.ToArray();
    byte[] ciphertext = new byte[plaintext.Length], tag = new byte[16];
    byte[] opened = new byte[plaintext.Length];

    Hkdf.Derive(DigestAlgorithm.Sha256, default, master, "example records v1"u8, key);
    Aead.Seal(AeadMode.Gcm, key, nonce, header, plaintext, ciphertext, tag);
    if (!Aead.TryOpen(AeadMode.Gcm, key, nonce, header, ciphertext, tag, opened))
        return 1;
    Console.WriteLine(Encoding.UTF8.GetString(opened));
    if (Aead.TryOpen(AeadMode.Gcm, key, nonce, "record 2"u8, ciphertext, tag, opened))
        return 1;
    Console.WriteLine("a changed header is rejected");
    return 0;
}
catch (NotSupportedException error)
{
    Console.Error.WriteLine($"This library build lacks HKDF or AES-GCM: {error.Message}");
    return 1;
}
finally
{
    CryptographicOperations.ZeroMemory(master);
    CryptographicOperations.ZeroMemory(key);
}
