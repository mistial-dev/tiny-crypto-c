// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using OpenPhysical.TinyCryptoNet;

internal static partial class Program
{
    // Ed25519, Ed448 and ML-DSA through the message and certificate signature calls.
    private static void CheckMessageSignatures()
    {
        var algorithms = new Dictionary<string, (string Algorithm, string KeyPrefix)>
        {
            ["ed25519"] = ("300506032b6570", "302a300506032b6570032100"),
            ["ed448"] = ("300506032b6571", "3043300506032b6571033a00"),
        };
        string support = Path.Combine(ValidationVectors, "..", "support");
        string header = File.ReadAllText(Path.Combine(support, "eddsa_x509_fixtures.h")) +
            File.ReadAllText(Path.Combine(support, "mldsa_x509_fixtures.h"));
        byte[] Fixture(string name)
        {
            Match array = Regex.Match(header, @"uint8_t " + name + @"\[\] = \{(.*?)\};",
                RegexOptions.Singleline);
            Require(array.Success, "Missing signature fixture " + name + ".");
            MatchCollection octets = Regex.Matches(array.Groups[1].Value, "0x([0-9a-f]{2})");
            var data = new byte[octets.Count];
            for (int i = 0; i < data.Length; ++i)
                data[i] = byte.Parse(octets[i].Groups[1].Value, NumberStyles.HexNumber);
            return data;
        }

        var seen = new HashSet<string>();
        foreach (string line in File.ReadLines(Path.Combine(ValidationVectors, "eddsa", "rfc8032.vectors")))
        {
            string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 7 || !algorithms.TryGetValue(fields[0], out var row) ||
                fields[2] == "-" || fields[4] != "-" || !seen.Add(fields[0]))
                continue;
            byte[] algorithm = Convert.FromHexString(row.Algorithm);
            byte[] key = Convert.FromHexString(row.KeyPrefix + fields[1]);
            byte[] signature = Convert.FromHexString(fields[3]);
            ReadOnlyMemory<byte>[] parts = [Convert.FromHexString(fields[2])];
            Require(X509.VerifyMessage(parts, algorithm, signature, key, 2_000_000, out _),
                fields[0] + " message signature rejected.");
            signature[0] ^= 1;
            Require(!X509.VerifyMessage(parts, algorithm, signature, key, 2_000_000, out _),
                fields[0] + " altered signature accepted.");
        }
        Require(seen.Count == algorithms.Count, "Missing EdDSA message vectors.");

        var limits = new ParseLimits(8192, 8192, 4096, 32, 200_000_000);
        foreach (string name in new[] { "ed25519", "ed448", "mldsa44", "mldsa65", "mldsa87" })
        {
            byte[] leaf = Fixture(name + "_leaf"), issuer = Fixture(name + "_ca");
            Require(X509.VerifySignature(leaf, issuer, limits, out _),
                name + " certificate signature rejected.");
            leaf[^1] ^= 1;
            Require(!X509.VerifySignature(leaf, issuer, limits, out _),
                name + " altered certificate accepted.");
        }
    }
}
