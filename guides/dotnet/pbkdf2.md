<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Set a work limit for PBKDF2

A file header tells you how to derive a key from a password. It includes a
salt, an iteration count and a key length. Before you spend time deriving
the key, check how much work the file asks for.

PBKDF2 with HMAC-SHA-256 produces 32 bytes per block. A request for **33
bytes** needs a second block for the last byte. At 10 iterations per block,
that costs 20 HMAC calls. Try a budget of 19 first, then 20 with the same
inputs. The second call should produce the following 33 bytes.

```text
23ce86ad987b9b90be014d07a1a1f076af0ca77a7028a175a8b03d23cd40bf124f
```

## Check both sides of the limit

These public test inputs use a small iteration count so you can check
the arithmetic. The password is the seven ASCII bytes of `example`.
The salt is 16 copies of the byte `0x51`.

Use the [full .NET build](/dotnet/examples/). `Pbkdf2.GetSize` gives the
digest width. The length of the destination selects how many bytes to
derive. Check the result against the .NET implementation.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] salt = new byte[16];
Array.Fill(salt, (byte)0x51);
byte[] key = new byte[33];
try
{
    const DigestAlgorithm hash = DigestAlgorithm.Sha256;
    try
    {
        Pbkdf2.Derive(hash, "example"u8, salt, 10, 19, key);
        throw new InvalidOperationException("Expected the work limit.");
    }
    catch (OverflowException)
    {
        // The first call exceeds the budget by one HMAC call.
    }
    Pbkdf2.Derive(hash, "example"u8, salt, 10, 20, key);
    byte[] expected = Rfc2898DeriveBytes.Pbkdf2(
        "example"u8, salt, 10, HashAlgorithmName.SHA256, key.Length);
    Console.WriteLine(Convert.ToHexString(key).ToLowerInvariant());
    if (!CryptographicOperations.FixedTimeEquals(key, expected))
        throw new CryptographicException("PBKDF2 mismatch.");
}
finally
{
    CryptographicOperations.ZeroMemory(key);
}
```

## Compare the cost of a 33-byte key

The file format tells you which hash to use. Changing it changes the key,
even if you keep the password, salt and iteration count the same.
For this exercise, hold those three inputs fixed and try each supported
hash in a separate run of PBKDF2.

| HMAC hash | Bytes per block | Blocks for 33 bytes | Calls at 10 iterations |
| --- | ---: | ---: | ---: |
| SHA-1 | 20 | 2 | 20 |
| SHA-224 | 28 | 2 | 20 |
| SHA-256 | 32 | 2 | 20 |
| SHA-384 | 48 | 1 | 10 |
| SHA-512 | 64 | 1 | 10 |

Use the [full build](/dotnet/examples/) for this second program. The
SHA-256 line should match the first example. For SHA-384 and SHA-512,
one block already contains all 33 bytes, so a budget of 10 works.

SHA-1 is deprecated, so .NET reports `TCDEP001`, which the program suppresses.

```csharp
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

#pragma warning disable TCDEP001 // SHA-1 is deprecated.

byte[] salt = new byte[16];
Array.Fill(salt, (byte)0x51);
byte[] key = new byte[33];
DigestAlgorithm[] hashes = {
    DigestAlgorithm.Sha1, DigestAlgorithm.Sha224, DigestAlgorithm.Sha256,
    DigestAlgorithm.Sha384, DigestAlgorithm.Sha512
};

foreach (var hash in hashes)
{
    uint budget = Pbkdf2.GetSize(hash) < key.Length ? 20u : 10u;
    try
    {
        Pbkdf2.Derive(hash, "example"u8, salt, 10, budget, key);
        Console.WriteLine($"{hash.ToString().ToLowerInvariant()} {Convert.ToHexString(key).ToLowerInvariant()}");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(key);
    }
}
```

## Read a file safely

Set a maximum HMAC budget in your application. Computing the budget from
the file's iteration count would let the file choose the limit. Check the
salt, password and requested key lengths before allocating memory. Also
enforce your minimum iteration policy when creating new records.

Only print derived bytes for public test inputs. A successful derivation
gives you key bytes even for a wrong password. Use the file format's
[authentication check](/dotnet/aead/) before using the decrypted content.
If the input is already a shared secret, check whether the format calls for
[HKDF](/dotnet/hkdf/) instead.
