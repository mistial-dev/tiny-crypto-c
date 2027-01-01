// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

byte[] input = "abc"u8.ToArray();
byte[] digest = new byte[32];
int written = Digest.Compute(DigestAlgorithm.Sha256, input, digest);
if (written != digest.Length || !digest.AsSpan().SequenceEqual(SHA256.HashData(input)))
{
    Console.Error.WriteLine("The installed package computed a wrong SHA-256 digest");
    return 1;
}
Console.WriteLine("The installed package works");
return 0;
