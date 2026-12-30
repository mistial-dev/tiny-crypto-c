// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPathWorkspace(bool enabled, bool full)
    {
        if (!enabled)
        {
            RequireUnsupported(() => new PathWorkspace().Dispose());
            return;
        }
        using var job = new PathWorkspace();
        // The anchor case certificates use ECDSA, which the card profile omits.
        if (full) CheckAnchorExceptions(job);
        string directory = Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen");
        byte[] Read(string file) => File.ReadAllBytes(Path.Combine(directory, file));
        byte[] root = Read("root.der"), issuer = Read("issuer.der"), card = Read("card.der");
        var limits = new ParseLimits(4096, 4096, 1024, 16, 200_000_000);
        var policy = new PathPolicy(new DateTimeOffset(2026, 9, 29, 0, 0, 0, TimeSpan.Zero), limits);
        var built = job.Build(card, [root], [issuer], policy);
        Require(job.Size > 0 && built.WorkUsed > 0 && built.AnchorIndex == 0 &&
            built.IntermediateIndices is [0], "Unexpected certificate path.");
        var ordered = job.Validate(card, root, [issuer], policy);
        Require(ordered.IntermediateIndices is [0], "Unexpected ordered path.");
        var bare = job.ValidateBare(card, issuer[97..133], issuer[133..427], [], policy);
        Require(bare.Policies.Length == 1 &&
            bare.Policies[0].AsSpan().SequenceEqual(Convert.FromHexString("2B0601040181E35202010311")),
            "Unexpected accepted policy.");
        if (full)
        {
            var at = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            Require(job.OcspRequest(card, issuer, limits).Length == 96, "Unexpected OCSP request.");
            var good = job.VerifyOcsp(Read("card-ocsp-good.der"), card, issuer, at, limits, 1);
            Require(good.Status == OcspStatus.Good && good.ProducedAt == at && good.Responder.Length == 0,
                "Unexpected issuer-signed response.");
            // The optional mode tolerates the missing nonce of a pre-produced response.
            var tolerated = job.VerifyOcsp(Read("card-ocsp-good.der"), card, issuer, at, limits, 1,
                nonce: new byte[32], nonceMode: OcspNonceMode.Optional);
            Require(tolerated.Status == OcspStatus.Good, "Optional nonce mode rejected the response.");
            byte[] changed = Read("card-ocsp-good.der");
            changed[^1] ^= 1;
            bool refused = false;
            try { job.VerifyOcsp(changed, card, issuer, at, limits, 1); }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException
                or System.Security.Cryptography.CryptographicException) { refused = true; }
            Require(refused, "Accepted an OCSP response with a changed signature.");
            var revoked = job.VerifyOcsp(Read("card-ocsp-revoked.der"), card, issuer, at, limits, 1);
            Require(revoked.Status == OcspStatus.Revoked && revoked.RevokedAt?.Year == 2025,
                "Unexpected revocation time.");
            CheckUnknownOcsp(job, limits);
        }
        else RequireUnsupported(() => job.OcspRequest(card, issuer, limits));
        RequireOverflow(() => job.Validate(card, root, [issuer], policy with { Limits = limits with { Work = 0 } }));
        // Warm up after a failed call. Reusing scratch must leave prior reports owned by the caller.
        ReadOnlyMemory<byte>[] chain = [issuer];
        var recovered = job.Validate(card, root, chain, policy);
        Require(recovered.IntermediateIndices is [0] &&
            !ReferenceEquals(ordered.IntermediateIndices, recovered.IntermediateIndices) &&
            bare.Policies[0].AsSpan().SequenceEqual(Convert.FromHexString("2B0601040181E35202010311")),
            "Path reports changed after workspace reuse.");

        // A fresh array of native policy spans alone would exhaust this allocation budget.
        long descriptorBytes = (long)new PathCapacity().Policies * 2 * IntPtr.Size;
        long start = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 4; ++i)
            job.Validate(card, root, chain, policy);
        Require(GC.GetAllocatedBytesForCurrentThread() - start < 4 * descriptorBytes,
            "Path validation allocated a new policy buffer per call.");
    }

    /// <summary>An authenticated "unknown" is its own status, never good.</summary>
    private static void CheckUnknownOcsp(PathWorkspace job, ParseLimits limits)
    {
        byte[] Icam(string name) =>
            File.ReadAllBytes(Path.Combine(ValidationVectors, "x509", "ocsp", "icam", name));
        var at = new DateTimeOffset(2026, 9, 28, 9, 0, 0, TimeSpan.Zero);
        var result = job.VerifyOcsp(Icam("content_signer_unknown.der"), Icam("target.der"),
            Icam("issuer.der"), at, limits, 1, 4, skewSeconds: 300, maxAgeSeconds: 172800);
        Require(result.Status == OcspStatus.Unknown && result.RevokedAt is null,
            "Unexpected status for an unknown certificate.");
    }

    /// <summary>Replay the exception and depth cases of issues 99 to 101, 103, 111 and 118
    /// through path building and certificate validation.</summary>
    private static void CheckAnchorExceptions(PathWorkspace job)
    {
        string path = Path.Combine(ValidationVectors, "x509", "regression", "cases.json");
        using var file = JsonDocument.Parse(File.ReadAllBytes(path));
        var limits = new ParseLimits(4096, 4096, 512, 16, 1_000_000);
        int count = 0;
        foreach (var test in file.RootElement.GetProperty("cases").EnumerateArray())
        {
            if (test.GetProperty("issue").GetInt32() is not (99 or 100 or 101 or 103 or 111 or 118) ||
                // The CRL cases of issue 111 are for the native reader.
                test.GetProperty("issue").GetInt32() == 111 &&
                test.GetProperty("crls").GetArrayLength() != 0)
                continue;
            uint Setting(string key) => test.TryGetProperty("settings", out var settings) &&
                settings.TryGetProperty(key, out var value)
                    ? uint.Parse(value.GetString()!, CultureInfo.InvariantCulture) : 0;
            ReadOnlyMemory<byte>[] List(string key) => test.GetProperty(key).EnumerateArray()
                .Select(item => (ReadOnlyMemory<byte>)item.GetBytesFromBase64()).ToArray();
            uint flags = Setting("TC_X509_FLAGS");
            uint baseline = flags & (uint)NativeConstants.X509PathBaselineRequirements;
            var exceptions = (PathExceptions)(flags - baseline);
            uint skew = Setting("TC_X509_SKEW");
            // Zero is a depth limit, so only a missing setting leaves depth unlimited.
            int? depth = test.TryGetProperty("settings", out var settings) &&
                settings.TryGetProperty("TC_X509_MAX_DEPTH", out _)
                    ? (int)Setting("TC_X509_MAX_DEPTH") : null;
            var at = DateTimeOffset.Parse(test.GetProperty("at").GetString()!,
                CultureInfo.InvariantCulture);
            byte[] target = test.GetProperty("target").GetBytesFromBase64();
            var anchors = List("anchors");
            var crls = List("crls");
            // Credential validation takes CRL issuers as candidates, anchors included.
            var candidates = crls.Length == 0 ? List("candidates")
                : [.. List("candidates"), .. anchors];
            bool valid = test.GetProperty("path").GetString() == "valid";
            string name = test.GetProperty("name").GetString()!;
            var policy = new PathPolicy(at, limits, SkewSeconds: skew, Exceptions: exceptions,
                MaxDepth: depth, BaselineRequirements: baseline != 0);
            // Path building takes no CRLs, and its certificate limit is fixed.
            bool bounded = Setting("TC_X509_MAX_CERTIFICATES") != 0;
            if (crls.Length == 0 && !bounded)
                Require(Accepts(() => job.Build(target, anchors, candidates, policy)) == valid,
                    $"Path building: {name}");
            ++count;
            // Certificate validation takes no clock skew or certificate limit.
            if (skew != 0 || bounded)
                continue;
            var trust = new ValidationTrust(anchors, candidates, crls)
            { Exceptions = exceptions, MaxDepth = depth, BaselineRequirements = baseline != 0 };
            // A CRL case passes only when its revocation status is established.
            bool accepted = crls.Length == 0
                ? valid
                : test.TryGetProperty("revocation", out var status) &&
                    status.GetString() == "unrevoked";
            Require(Accepts(() => Validation.ValidateCertificate(target, trust, at,
                crls.Length == 0 ? RevocationPolicy.WhenAvailable : RevocationPolicy.Required))
                == accepted, $"Certificate validation: {name}");
        }
        Require(count > 0, "Missing regression cases.");
        // Zero is a depth limit, so a negative value has no meaning.
        var root = (ReadOnlyMemory<byte>)new byte[] { 0x30, 0 };
        foreach (Action operation in new Action[]
        {
            () => job.Build(root.Span, [root], [], new PathPolicy(default, limits, MaxDepth: -1)),
            () => Validation.ValidateCertificate(root.Span, new ValidationTrust([root]) { MaxDepth = -1 },
                DateTimeOffset.UnixEpoch),
        })
        {
            bool rejected = false;
            try { operation(); }
            catch (ArgumentOutOfRangeException) { rejected = true; }
            Require(rejected, "A negative depth limit was accepted.");
        }
    }

    private static bool Accepts(Action operation)
    {
        try
        {
            operation();
            return true;
        }
        catch (ValidationException)
        {
            return false;
        }
    }
}
