// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Required CRL coverage for an otherwise valid path.</summary>
public enum RevocationPolicy : uint
{
    /// <summary>Require complete revocation evidence. A certificate with noRevAvail
    /// (RFC 9608) has none, so it passes with revocation unchecked.</summary>
    Required = HostConstants.RevocationRequired,
    /// <summary>Check available evidence and report incomplete coverage.</summary>
    WhenAvailable = HostConstants.RevocationWhenAvailable,
    /// <summary>As Required, and a certificate with noRevAvail needs evidence too.</summary>
    RequiredForAll = HostConstants.RevocationRequiredForAll,
}

/// <summary>Exceptions for one validation call. Certificate and card validation accept
/// only Strict or CrlThisUpdate. CMS validation accepts combinations.</summary>
[Flags]
public enum ValidationCompatibility : uint
{
    /// <summary>Require numbered CRLs, DER CMS framing and attributes, and NULL rsaEncryption parameters.</summary>
    Strict = HostConstants.CompatStrict,
    /// <summary>Allow ordering unnumbered CRLs by thisUpdate.</summary>
    CrlThisUpdate = HostConstants.CompatCrlThisUpdate,
    /// <summary>Allow BER framing of the CMS envelope.</summary>
    CmsBerEnvelope = HostConstants.CompatCmsBerEnvelope,
    /// <summary>Accept the received order of definite-length signed attributes.</summary>
    CmsBerAttributes = HostConstants.CompatCmsBerAttributes,
    /// <summary>Allow omitted rsaEncryption parameters in CMS.</summary>
    CmsAbsentRsaParameters = HostConstants.CompatCmsAbsentRsaParameters,
}

/// <summary>Exceptions to the default certificate checks. Each one accepts paths that the defaults
/// reject, so set only what a deployment's certificates need and record why. CRL signer and OCSP
/// responder paths receive the same value.</summary>
[Flags]
public enum PathExceptions : uint
{
    /// <summary>Apply every default check.</summary>
    None = 0,
    /// <summary>Accept certificates that break the RFC 5280 section 4 profile. An excluded
    /// <c>.example.com</c> constraint leaves <c>example.com</c> itself allowed. Signatures,
    /// validity, names, policies and cA are still checked.</summary>
    /// <remarks>Relaxed checks:
    /// <list type="bullet">
    /// <item><description>a zero, negative or over 20 octet serial number</description></item>
    /// <item><description>no authorityKeyIdentifier keyIdentifier outside self-signed certificates</description></item>
    /// <item><description>no subjectKeyIdentifier in a CA certificate, or no keyUsage in an issuer</description></item>
    /// <item><description>non-critical basicConstraints (CA), nameConstraints, policyConstraints or inhibitAnyPolicy</description></item>
    /// <item><description>a critical extension that the profile requires to be non-critical</description></item>
    /// <item><description>a keyUsage that the certificate's own key cannot perform</description></item>
    /// <item><description>a subjectAltName dNSName outside the preferred name syntax (section 4.2.1.6), where a whole left-most * label is allowed</description></item>
    /// <item><description>a dNSName name constraint with a leading period (section 4.2.1.10), which then matches proper subdomains only</description></item>
    /// </list></remarks>
    AllowProfileViolations = NativeConstants.X509PathAllowProfileViolations,
    /// <summary>Ignore the validity period of an anchor certificate. A retired root then
    /// stays trusted until its record is removed.</summary>
    AllowExpiredAnchor = NativeConstants.X509PathAllowExpiredAnchor,
    /// <summary>Accept an anchor certificate whose basicConstraints says cA FALSE. Its key
    /// was issued for another purpose, and whoever holds it can issue certificates
    /// this path accepts.</summary>
    AllowNonCaAnchor = NativeConstants.X509PathAllowNonCaAnchor,
    /// <summary>Accept signatures over SHA-1. Chosen-prefix collisions let an attacker
    /// prepare two certificates that share one signature.</summary>
    AllowSha1 = NativeConstants.X509PathAllowSha1,
    /// <summary>Accept keys below 112-bit strength: RSA under 2048 bits and curves under
    /// 224 bits. The build must also support the size.</summary>
    AllowWeakKeys = NativeConstants.X509PathAllowWeakKeys,
    /// <summary>Accept nameConstraints, policyConstraints and inhibitAnyPolicy extensions
    /// marked non-critical (RFC 5280 sections 4.2.1.10, 4.2.1.11 and 4.2.1.14 require
    /// them to be critical). The constraints still apply. The PIV, PIV-I, CIV and TWIC
    /// card validators set this themselves.</summary>
    AllowNoncriticalConstraints = NativeConstants.X509PathAllowNoncriticalConstraints
}

/// <summary>Required key usage bits, in RFC 5280 section 4.2.1.3 order.</summary>
[Flags]
public enum CertificateKeyUsage : ushort
{
    /// <summary>Apply the protocol's usage policy.</summary>
    None = 0,
    /// <summary>Digital signature.</summary>
    DigitalSignature = NativeConstants.KeyUsageDigitalSignature,
    /// <summary>Content commitment.</summary>
    ContentCommitment = NativeConstants.KeyUsageContentCommitment,
    /// <summary>Key encipherment.</summary>
    KeyEncipherment = NativeConstants.KeyUsageKeyEncipherment,
    /// <summary>Data encipherment.</summary>
    DataEncipherment = NativeConstants.KeyUsageDataEncipherment,
    /// <summary>Key agreement.</summary>
    KeyAgreement = NativeConstants.KeyUsageKeyAgreement,
    /// <summary>Certificate signing.</summary>
    CertificateSign = NativeConstants.KeyUsageCertSign,
    /// <summary>CRL signing.</summary>
    CrlSign = NativeConstants.KeyUsageCrlSign,
    /// <summary>Encipher only.</summary>
    EncipherOnly = NativeConstants.KeyUsageEncipherOnly,
    /// <summary>Decipher only.</summary>
    DecipherOnly = NativeConstants.KeyUsageDecipherOnly,
    /// <summary>All nine key usage bits.</summary>
    All = NativeConstants.KeyUsageAll
}

/// <summary>Explicit trust anchors, untrusted certificates and CRLs in DER.
/// Include CRL signers among candidates even when trusted as anchors. The lists
/// are copied. Keep their underlying bytes unchanged for the lifetime of the store. Use a with /// expression to set the validation options of a trust copied from a store.</summary>
public sealed record ValidationTrust
{
    internal const int MaxAnchors = HostConstants.ValidationMaxAnchors;
    internal const int MaxCandidates = HostConstants.ValidationMaxCandidates;
    internal const int MaxCrls = HostConstants.ValidationMaxCrls;
    internal const int MaxParts = HostConstants.ValidationMaxParts;
    internal readonly ReadOnlyMemory<byte>[] Anchors, Candidates, Crls;

    /// <summary>Certificate checks to skip in every path validated with these records, CRL signers
    /// and OCSP responders included. A trust store keeps records only, so set this on the trust it
    /// returns.</summary>
    public PathExceptions Exceptions { get; init; }

    /// <summary>Most intermediates the target path may hold, or null for no limit. The target and
    /// self-issued intermediates are left out, so 0 means the anchor issued the target (RFC 5280
    /// section 6.1.4(l)). CRL signer paths are unlimited. A trust store keeps records only, so set
    /// this like <see cref="Exceptions"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown by validation for a negative value.</exception>
    public int? MaxDepth { get; init; }

    /// <summary>Require a TLS server path that follows the CA/Browser Forum TLS Baseline
    /// Requirements 2.3.2 in <see cref="Validation.ValidateCertificate"/>, with the target as the
    /// server certificate. CRL signer paths stay outside the profile. A build without the profile
    /// reports it as unsupported. A trust store keeps records only, so set this like
    /// <see cref="Exceptions"/>.</summary>
    /// <exception cref="ArgumentException">Thrown by every other validation operation.</exception>
    public bool BaselineRequirements { get; init; }

    private const PathFlags PolicyControls =
        PathFlags.RequireExplicitPolicy | PathFlags.InhibitMapping | PathFlags.InhibitAnyPolicy;

    private readonly PathFlags policyFlags;

    /// <summary>RequireExplicitPolicy, InhibitMapping and InhibitAnyPolicy for the target path. Set
    /// RequireExplicitPolicy to make <see cref="InitialPolicies"/> binding on every chain. Path build
    /// and check take <see cref="PathPolicy.Flags"/>. A trust store keeps records only, so set this
    /// like <see cref="Exceptions"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value holds another flag.</exception>
    public PathFlags PolicyFlags
    {
        get => policyFlags;
        init => policyFlags = (value & ~PolicyControls) == 0 ? value
            : throw new ArgumentOutOfRangeException(nameof(value), "Only policy flags apply to trust.");
    }

    /// <summary>Read each anchor as a DER TrustAnchorList (RFC 5914), keeping its name, path length,
    /// policy, name and usage controls. OCSP verification rejects it. A trust store keeps records
    /// only, so set this like <see cref="Exceptions"/>.</summary>
    public bool AnchorLists { get; init; }

    /// <summary>Initial policy set of the target path (RFC 5280 section 6.1.1 (c)): DER OID
    /// contents without tag and length. The list is copied. Keep the underlying bytes unchanged.
    /// Empty selects the default, which is anyPolicy except for CIV content signers: they and their
    /// paths need CertiPath id-civContentSigning, so name another CIV issuer's content-signing
    /// policies here. anyPolicy (55 1D 20 00) accepts every signer policy. PIV and PIV-I signers
    /// are rejected under a set without a content-signing policy of their profile. CRL signer paths
    /// keep anyPolicy. A trust store keeps records only, so set this like
    /// <see cref="Exceptions"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set holds more than 128 entries.</exception>
    /// <exception cref="ArgumentException">Thrown by validation for an empty or malformed OID, and
    /// by path revocation for any set.</exception>
    public ReadOnlyMemory<ReadOnlyMemory<byte>> InitialPolicies
    {
        get => initialPolicies;
        init => initialPolicies = value.Length <= MaxParts
            ? value.ToArray()
            : throw new ArgumentOutOfRangeException(nameof(InitialPolicies));
    }

    private readonly ReadOnlyMemory<byte>[] initialPolicies = [];

    /// <summary>Supply 1–32 anchors, up to 128 candidates and up to 128 CRLs.</summary>
    /// <param name="anchors">One to 32 explicitly trusted certificates.</param>
    /// <param name="candidates">Up to 128 untrusted certificates for path building.</param>
    /// <param name="crls">Up to 128 encoded certificate revocation lists.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The anchor set is empty or a record count exceeds its limit.
    /// </exception>
    public ValidationTrust(ReadOnlySpan<ReadOnlyMemory<byte>> anchors,
        ReadOnlySpan<ReadOnlyMemory<byte>> candidates = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> crls = default)
    {
        if (anchors.IsEmpty)
            throw new ArgumentOutOfRangeException(nameof(anchors));
        CheckCounts(anchors.Length, candidates.Length, crls.Length);
        Anchors = anchors.ToArray();
        Candidates = candidates.ToArray();
        Crls = crls.ToArray();
    }

    internal static void CheckCounts(int anchors, int candidates, int crls)
    {
        if (anchors > MaxAnchors)
            throw new ArgumentOutOfRangeException(nameof(anchors));
        if (candidates > MaxCandidates)
            throw new ArgumentOutOfRangeException(nameof(candidates));
        if (crls > MaxCrls)
            throw new ArgumentOutOfRangeException(nameof(crls));
    }
}

/// <summary>
/// Successful path or CMS validation. Check revocation coverage against the application policy.
/// </summary>
/// <param name="AnchorIndex">Zero-based trust anchor index for a certificate, null for CMS.</param>
/// <param name="RevocationChecked">True for complete revocation coverage.</param>
/// <param name="RemainingWork">Unspent validation work units.</param>
public readonly record struct ValidationReport(nuint? AnchorIndex, bool RevocationChecked, nuint RemainingWork);

/// <summary>Credential profile for certificate usage and identifier rules.</summary>
public enum CardProfile : uint
{
    /// <summary>Federal PIV.</summary>
    Piv = HostConstants.CardPiv,
    /// <summary>Legacy TWIC.</summary>
    TwicLegacy = HostConstants.CardTwicLegacy,
    /// <summary>NEXGEN TWIC.</summary>
    TwicNexgen = HostConstants.CardTwicNexgen,
    /// <summary>PIV-Interoperable.</summary>
    PivI = HostConstants.CardPivi,
    /// <summary>Commercial Identity Verification.</summary>
    Civ = HostConstants.CardCiv,
}

/// <summary>Key reference of the certificate under validation.</summary>
public enum CardKey : uint
{
    /// <summary>Requires the CHUID GUID and an empty purpose.</summary>
    PivAuthentication = HostConstants.CardKeyPivAuthentication,
    /// <summary>Uses the selected profile's card authentication EKU rules.</summary>
    CardAuthentication = HostConstants.CardKeyCardAuthentication,
}

/// <summary>Identifiers borrow the original DER certificate. Empty spans represent absent fields.</summary>
public readonly ref struct CardCertificateReport
{
    /// <summary>Certificate path and revocation coverage.</summary>
    public ValidationReport Validation { get; }
    /// <summary>FASC-N bytes.</summary>
    public ReadOnlySpan<byte> Fascn { get; }
    /// <summary>Encoded FASC-N OID value.</summary>
    public ReadOnlySpan<byte> FascnOid { get; }
    /// <summary>Card UUID URN.</summary>
    public ReadOnlySpan<byte> UuidUrn { get; }
    /// <summary>Cardholder UUID URN.</summary>
    public ReadOnlySpan<byte> CardholderUuidUrn { get; }

    internal CardCertificateReport(ReadOnlySpan<byte> encoded, scoped ReadOnlySpan<nuint> row,
        ValidationReport validation)
    {
        Validation = validation;
        Fascn = ParsedFields.Field(encoded, row, 0);
        FascnOid = ParsedFields.Field(encoded, row, 2);
        UuidUrn = ParsedFields.Field(encoded, row, 4);
        CardholderUuidUrn = ParsedFields.Field(encoded, row, 6);
    }
}

/// <summary>The native verifier rejected the supplied evidence.</summary>
public sealed class ValidationException : CryptographicException
{
    /// <summary>Native status, such as Invalid, Revoked, Unavailable, Stale or
    /// RevocationUnknown.</summary>
    public NativeStatus Status { get; }

    internal ValidationException(int status) : base($"Validation failed with status {status}.") =>
        Status = (NativeStatus)status;
}

/// <summary>Comparison of the signingCertificate attributes (RFC 5035) with the signer.</summary>
public enum SigningCertificateRule : uint
{
    /// <summary>The attributes must name the certificate that verified the signature.</summary>
    Check = HostConstants.CmsSigningCertificateCheck,
    /// <summary>Footgun (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE): skip the comparison, so another
    /// certificate for the signing key is accepted. See docs/footguns-dotnet.md.</summary>
    [Experimental("TCFG008")]
    Unchecked = HostConstants.CmsSigningCertificateUnchecked,
}

/// <summary>Trust validation with caller-selected evidence and a whole-second evaluation time.
/// Supply purpose as the required extended key usage OID value without tag or length.
/// Keep all buffers stable through the call. Exhausted limits raise OverflowException.</summary>
public static unsafe partial class Validation
{
    /// <summary>Validate a DER certificate and its path under RFC 5280 section 6.</summary>
    /// <param name="encoded">DER certificate to validate.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static ValidationReport ValidateCertificate(ReadOnlySpan<byte> encoded,
        ValidationTrust trust, DateTimeOffset at, RevocationPolicy revocation = RevocationPolicy.Required,
        ReadOnlySpan<byte> purpose = default, CertificateKeyUsage keyUsage = CertificateKeyUsage.None,
        nuint work = ValidationDefaults.Work,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict) =>
        WithTrust(encoded, trust, at, revocation, purpose, keyUsage, work, compatibility,
            static (bytes, sources, budget, workspace) =>
            {
                NativeValidationReport report;
                int status = NativeCrypto.TC_FFI_x509_validate(bytes, sources, budget, workspace, &report);
                return Report(status, report);
            });

    /// <summary>Validate 9E or 9A (supply its CHUID GUID). For leaf OCSP set maxResponses
    /// and a delegate candidate limit. Issuer revocation still uses CRLs.</summary>
    /// <param name="encoded">DER certificate to validate.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="keyReference">Slot 9E for card authentication or 9A for PIV authentication.</param>
    /// <param name="cardGuid">Authenticated CHUID GUID for slot 9A.</param>
    /// <param name="twicReaderPolicy">
    /// Allow the registered PIV and TWIC identifier pairs for a TWIC reader.
    /// </param>
    /// <param name="ocsp">Optional OCSP response for the target certificate.</param>
    /// <param name="maxResponses">Upper bound on OCSP SingleResponse entries.</param>
    /// <param name="maxCertificates">Bound on responder certificate candidates.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated certificate identity and path details.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static CardCertificateReport ValidateCardCertificate(ReadOnlySpan<byte> encoded,
        ValidationTrust trust, DateTimeOffset at, CardProfile profile, CardKey keyReference,
        ReadOnlySpan<byte> cardGuid = default, bool twicReaderPolicy = false,
        ReadOnlySpan<byte> ocsp = default, nuint maxResponses = 0, nuint maxCertificates = 0,
        RevocationPolicy revocation = RevocationPolicy.Required, ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = ValidationDefaults.Work,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        var row = new nuint[8];
        fixed (byte* guid = cardGuid, response = ocsp)
        {
            var request = new CardCertificateRequest
            {
                CardGuid = new(guid, cardGuid.Length), Ocsp = new(response, ocsp.Length),
                MaxResponses = maxResponses, MaxCertificates = maxCertificates,
                Profile = profile, KeyReference = keyReference,
                TwicReaderPolicy = twicReaderPolicy ? 1u : 0u
            };
            var result = WithTrust(encoded, trust, at, revocation, purpose, keyUsage, work,
                compatibility, (bytes, sources, budget, workspace) =>
                {
                    var card = request;
                    NativeValidationReport report;
                    fixed (nuint* identifiers = row)
                    {
                        int status = NativeCrypto.TC_FFI_piv_card_certificate_validate(bytes,
                            &card, identifiers, (nuint)row.Length, sources, budget, workspace, &report);
                        return Report(status, report);
                    }
                });
            return new(encoded, row, result);
        }
    }

    /// <summary>Select the signed CHUID schema for the application and credential.</summary>
    /// <param name="application">Application selected on the card.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="pivLegacy">Select legacy PIV handling for this card.</param>
    /// <returns>CHUID schema to use for the selected application and profile.</returns>
    public static ChuidProfile CardChuidProfile(PivApplication application, CardProfile profile,
        bool pivLegacy = false)
    {
        NativeAbi.CheckAbi();
        ChuidProfile schema;
        FfiStatus.Check(NativeCrypto.TC_FFI_piv_card_chuid_profile(
            application, profile, pivLegacy ? 1u : 0u, &schema), "CHUID profile");
        return schema;
    }

    /// <summary>Validate the 9E certificate and signed CHUID before any dependent objects.</summary>
    /// <param name="card">DER Card Authentication certificate from slot 9E.</param>
    /// <param name="signedChuid">Complete signed CHUID object.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="schema">Expected signed CHUID schema.</param>
    /// <param name="twicReaderPolicy">
    /// Allow the registered PIV and TWIC identifier pairs for a TWIC reader.
    /// </param>
    /// <param name="biometric">Optional biometric object to verify against the credential.</param>
    /// <param name="format">Expected biometric record format.</param>
    /// <param name="signatureKind">Required biometric signature profile.</param>
    /// <param name="requireCurrent">Require the biometric to be current at the evaluation time.</param>
    /// <param name="security">Optional Security Object container with its signed digest map.</param>
    /// <param name="objects">Container identifiers and corresponding digest inputs.</param>
    /// <param name="singleDigest">Check one named digest instead of requiring the complete inventory.</param>
    /// <param name="unsignedChuid">Check the TWIC unsigned CHUID after validating the full inventory.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <param name="signingCertificate">
    /// Signing-certificate comparison. The default compares. The Unchecked value is a footgun.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    /// <remarks>Supply complete CHUID and security containers. For a biometric, pass the BC
    /// value. Each inventory entry pairs a container ID with the bytes to hash. Omitting
    /// objects authenticates only the map. Set singleDigest to check one object, or
    /// unsignedChuid to check TWIC container 3002 after validating the full inventory.
    /// The report identifies the card anchor and revocation coverage across all paths.</remarks>
    public static ValidationReport ValidatePivCredential(ReadOnlySpan<byte> card,
        ReadOnlySpan<byte> signedChuid, ValidationTrust trust, DateTimeOffset at,
        CardProfile profile, ChuidProfile schema, bool twicReaderPolicy = false,
        ReadOnlyMemory<byte>? biometric = null, PivCbeffFormat format = PivCbeffFormat.Unknown,
        PivCmsKind signatureKind = PivCmsKind.Biometric, bool requireCurrent = true,
        ReadOnlyMemory<byte>? security = null,
        (ushort Container, ReadOnlyMemory<byte> Value)[]? objects = null,
        bool singleDigest = false, bool unsignedChuid = false,
        RevocationPolicy revocation = RevocationPolicy.Required, nuint work = ValidationDefaults.Work,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict,
        SigningCertificateRule signingCertificate = SigningCertificateRule.Check)
    {
        if (objects is { Length: 0 or > NativeConstants.LdsMaxGroups })
            throw new ArgumentOutOfRangeException(nameof(objects));
        if (biometric is { IsEmpty: true } || security is { IsEmpty: true })
            throw new ArgumentException("Empty credential object.");
        objects ??= [];
        var ids = Array.ConvertAll(objects, entry => entry.Container);
        using var pins = new PinnedParts(Array.ConvertAll(objects, entry => entry.Value));
        fixed (NativeBytes* values = pins.Descriptors)
        fixed (ushort* containers = ids)
        fixed (byte* input = signedChuid, record = biometric.GetValueOrDefault().Span,
               map = security.GetValueOrDefault().Span)
        {
            var chuid = new NativeBytes(input, signedChuid.Length);
            var bc = new NativeBytes(record, biometric.GetValueOrDefault().Length);
            var signedMap = new NativeBytes(map, security.GetValueOrDefault().Length);
            var keys = containers;
            var parts = values;
            uint certificateRule = (uint)signingCertificate;
            return WithTrust(card, trust, at, revocation, default, CertificateKeyUsage.None, work,
                compatibility, (bytes, sources, budget, workspace) =>
                {
                    NativeValidationReport report;
                    int status = NativeCrypto.TC_FFI_piv_credential_validate(
                        bytes, profile, chuid, schema, twicReaderPolicy ? 1u : 0u,
                        bc, format, signatureKind, requireCurrent ? 1u : 0u, signedMap,
                        keys, parts, (nuint)ids.Length, singleDigest ? 1u : 0u,
                        unsignedChuid ? 1u : 0u, certificateRule, sources, budget, workspace, &report);
                    return Report(status, report);
                }, cms: true);
        }
    }

    /// <summary>Validate a CMS ContentInfo and signer path. Supply expectedType as the
    /// content type OID value and signer as an optional required DER certificate.
    /// For detached content, provide up to 128 segments in signed order. The defaults
    /// select DER framing and the CMS attribute identifiers.</summary>
    /// <param name="encoded">CMS ContentInfo.</param>
    /// <param name="expectedType">Expected content type OID without its tag or length.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="signer">Optional DER signer certificate to require.</param>
    /// <param name="detached">Detached content fragments in their original signed order.</param>
    /// <param name="signerIndex">Zero-based signer position in signerInfos.</param>
    /// <param name="attributeOids">Attribute identifiers recognized in signed attributes.</param>
    /// <param name="otherAttributes">Policy for attributes outside the recognized set.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <param name="allowAnySignerKeyUsage">
    /// Accept a signer certificate whose keyUsage allows neither digitalSignature nor nonRepudiation.
    /// The default applies RFC 8550 section 4.4.2. Opt out only with a usage rule of your own, because
    /// an encryption or CA certificate can then sign.
    /// </param>
    /// <param name="signingCertificate">
    /// Signing-certificate comparison. The default compares. The Unchecked value is a footgun.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static ValidationReport ValidateCms(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> expectedType,
        ValidationTrust trust, DateTimeOffset at, ReadOnlySpan<byte> signer = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> detached = default, nuint signerIndex = 0,
        CmsAttributeOids attributeOids = CmsAttributeOids.Cms,
        CmsOtherAttributes otherAttributes = CmsOtherAttributes.SkipListed,
        RevocationPolicy revocation = RevocationPolicy.Required, ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = ValidationDefaults.Work,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict,
        bool allowAnySignerKeyUsage = false, SigningCertificateRule signingCertificate = SigningCertificateRule.Check)
        => WithCms(encoded, expectedType, trust, at, signer, detached, signerIndex, attributeOids,
            otherAttributes, revocation, purpose, keyUsage, work, compatibility, allowAnySignerKeyUsage,
            signingCertificate, static (bytes, request, sources, budget, workspace) =>
            {
                NativeValidationReport report;
                int status = NativeCrypto.TC_FFI_cms_validate(bytes, request, sources, budget, workspace, &report);
                return Report(status, report);
            });

    /// <summary>Verify the signature and build the signer path before checking revocation.
    /// Pass ContentInfo, or a single SignerInfo with its independently computed content digest.</summary>
    /// <param name="encoded">Complete CMS ContentInfo or one SignerInfo.</param>
    /// <param name="expectedType">Expected content type OID without its tag or length.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="signer">Optional DER signer certificate to require.</param>
    /// <param name="detached">Detached content fragments in their original signed order.</param>
    /// <param name="signerIndex">Zero-based signer position in signerInfos.</param>
    /// <param name="attributeOids">Attribute identifiers recognized in signed attributes.</param>
    /// <param name="otherAttributes">Policy for attributes outside the recognized set.</param>
    /// <param name="digest">Independently computed digest for a standalone SignerInfo.</param>
    /// <param name="certificates">Certificate set for standalone signer verification.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <param name="allowAnySignerKeyUsage">
    /// Accept a signer certificate whose keyUsage allows neither digitalSignature nor nonRepudiation.
    /// The default applies RFC 8550 section 4.4.2. Opt out only with a usage rule of your own, because
    /// an encryption or CA certificate can then sign.
    /// </param>
    /// <param name="signingCertificate">
    /// Signing-certificate comparison. The default compares. The Unchecked value is a footgun.
    /// </param>
    /// <returns>Verified signer path. Check revocation before relying on it.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static CmsPath BuildCmsPath(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> expectedType,
        ValidationTrust trust, DateTimeOffset at, ReadOnlySpan<byte> signer = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> detached = default, nuint signerIndex = 0,
        CmsAttributeOids attributeOids = CmsAttributeOids.Cms,
        CmsOtherAttributes otherAttributes = CmsOtherAttributes.SkipListed,
        ReadOnlySpan<byte> digest = default, ReadOnlySpan<byte> certificates = default,
        ReadOnlySpan<byte> purpose = default, CertificateKeyUsage keyUsage = CertificateKeyUsage.None,
        nuint work = ValidationDefaults.Work, ValidationCompatibility compatibility = ValidationCompatibility.Strict,
        bool allowAnySignerKeyUsage = false, SigningCertificateRule signingCertificate = SigningCertificateRule.Check)
    {
        fixed (byte* hash = digest, extra = certificates)
        {
            NativeBytes value = new(hash, digest.Length), embedded = new(extra, certificates.Length);
            return WithCms(encoded, expectedType, trust, at, signer, detached, signerIndex, attributeOids,
                otherAttributes, RevocationPolicy.Required, purpose, keyUsage, work, compatibility,
                allowAnySignerKeyUsage, signingCertificate,
                (bytes, request, sources, budget, workspace) =>
                {
                    NativeValidationReport report;
                    var members = new NativeBytes[ValidationTrust.MaxCandidates];
                    fixed (NativeBytes* path = members)
                        Check(NativeCrypto.TC_FFI_cms_path_build(bytes, request, value, embedded, sources,
                            budget, workspace, &report, path, (nuint)members.Length));
                    int count = 0;
                    while (count < members.Length && members[count].Length != 0)
                        count++;
                    var chain = new byte[count][];
                    for (int i = 0; i < count; i++)
                        chain[i] = new ReadOnlySpan<byte>(members[i].Data, checked((int)members[i].Length)).ToArray();
                    return new CmsPath(chain, report.AnchorIndex, report.Remaining);
                });
        }
    }

    private delegate TResult CmsOperation<TResult>(NativeBytes input, CmsRequest* request, NativeTrust* trust,
        nuint* budget, NativeWorkspace* workspace);

    private static TResult WithCms<TResult>(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> expectedType,
        ValidationTrust trust, DateTimeOffset at, ReadOnlySpan<byte> signer,
        ReadOnlySpan<ReadOnlyMemory<byte>> detached, nuint signerIndex, CmsAttributeOids attributeOids,
        CmsOtherAttributes otherAttributes, RevocationPolicy revocation, ReadOnlySpan<byte> purpose,
        CertificateKeyUsage keyUsage, nuint work, ValidationCompatibility compatibility,
        bool allowAnySignerKeyUsage, SigningCertificateRule signingCertificate, CmsOperation<TResult> operation)
    {
        if (detached.Length > ValidationTrust.MaxParts)
            throw new ArgumentOutOfRangeException(nameof(detached));
        using var pins = new PinnedParts(detached);
        fixed (NativeBytes* parts = pins.Descriptors)
        fixed (byte* oid = expectedType, certificate = signer)
        {
            var cms = new CmsRequest
            {
                ExpectedType = new(oid, expectedType.Length),
                Signer = new(certificate, signer.Length),
                Detached = parts,
                DetachedCount = (nuint)detached.Length,
                SignerIndex = signerIndex,
                AttributeOids = attributeOids,
                OtherAttributes = otherAttributes,
                SignerKeyUsage = allowAnySignerKeyUsage
                    ? (uint)HostConstants.CmsSignerKeyUsageAny
                    : (uint)HostConstants.CmsSignerKeyUsageSigning,
                SigningCertificate = (uint)signingCertificate
            };
            return WithTrust(encoded, trust, at, revocation, purpose, keyUsage, work, compatibility,
                (bytes, sources, budget, workspace) =>
                {
                    var request = cms;
                    return operation(bytes, &request, sources, budget, workspace);
                }, cms: true);
        }
    }

    /// <summary>Check a DER content signer's usage, policy, trust path and revocation
    /// under the selected card profile. Keep the same signer bytes for chain verification.</summary>
    /// <param name="signer">DER content signer certificate to validate.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static ValidationReport ValidateContentSigner(ReadOnlySpan<byte> signer,
        ValidationTrust trust, DateTimeOffset at, CardProfile profile,
        RevocationPolicy revocation = RevocationPolicy.Required, ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = ValidationDefaults.Work,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict) =>
        WithTrust(signer, trust, at, revocation, purpose, keyUsage, work, compatibility,
            (bytes, sources, budget, workspace) =>
            {
                NativeValidationReport report;
                int status = NativeCrypto.TC_FFI_piv_content_signer_validate(bytes, profile, sources,
                    budget, workspace, &report);
                return Report(status, report);
            });

    /// <summary>Validate the DER content signer and verify the card's 7F21 certificate,
    /// optionally through an intermediate. Choose P-256 or P-384 from the negotiated suite.
    /// Pass a 16-byte expected UUID to require an identity match. An empty UUID omits that check.
    /// The result borrows card. With WhenAvailable, check coverage using ValidateContentSigner.
    /// Secure messaging also requires key confirmation.</summary>
    /// <param name="card">Encoded card CVC.</param>
    /// <param name="signer">DER content signer certificate to validate.</param>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="remaining">Work units left after verification.</param>
    /// <param name="intermediate">Intermediate CVC for a two-link chain. Empty for a direct issuer.</param>
    /// <param name="expectedUuid">Expected 16-byte UUID. Empty omits the identity comparison.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Verified CVC fields borrowed from card.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static PivCvc ValidatePivCvc(ReadOnlySpan<byte> card, scoped ReadOnlySpan<byte> signer,
        EcCurve curve, ValidationTrust trust, DateTimeOffset at, CardProfile profile, out nuint remaining,
        scoped ReadOnlySpan<byte> intermediate = default, scoped ReadOnlySpan<byte> expectedUuid = default,
        RevocationPolicy revocation = RevocationPolicy.Required, scoped ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = ValidationDefaults.Work,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        var layout = new nuint[PivCvc.LayoutEntries];
        fixed (byte* issuer = signer, middle = intermediate, uuid = expectedUuid)
        {
            var certificate = new NativeBytes(issuer, signer.Length);
            var link = new NativeBytes(middle, intermediate.Length);
            var expected = new NativeBytes(uuid, expectedUuid.Length);
            remaining = WithTrust(card, trust, at, revocation, purpose, keyUsage, work, compatibility,
                (bytes, sources, budget, workspace) =>
                {
                    fixed (nuint* row = layout)
                        Check(NativeCrypto.TC_FFI_piv_cvc_validate(bytes, link, expected, certificate,
                            curve, profile, sources, budget, workspace, row, PivCvc.LayoutEntries));
                    return *budget;
                });
        }
        return new(card, layout);
    }

    internal static void Check(int status)
    {
        if (status is FfiStatus.Argument or FfiStatus.Limit)
            throw FfiStatus.Failure(status, "Validation");
        if (status != FfiStatus.Ok)
            throw new ValidationException(status);
    }

    private static ValidationReport Report(int status, NativeValidationReport report)
    {
        Check(status);
        return new(report.AnchorIndex == nuint.MaxValue ? null : report.AnchorIndex,
            report.RevocationChecked != 0, report.Remaining);
    }

    // All borrowed pointers are valid only for the synchronous native call.
    private delegate TResult TrustOperation<TResult>(NativeBytes input, NativeTrust* trust,
        nuint* budget, NativeWorkspace* workspace);

    private static TResult WithTrust<TResult>(ReadOnlySpan<byte> encoded, ValidationTrust trust,
        DateTimeOffset at, RevocationPolicy revocation, ReadOnlySpan<byte> purpose,
        CertificateKeyUsage keyUsage, nuint work, ValidationCompatibility compatibility,
        TrustOperation<TResult> operation, bool cms = false)
    {
        ArgumentNullException.ThrowIfNull(trust);
        if (at.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentException("Use whole seconds.", nameof(at));
        if (!Enum.IsDefined(revocation))
            throw new ArgumentOutOfRangeException(nameof(revocation));
        var allowed = ValidationCompatibility.CrlThisUpdate;
        if (cms)
            allowed |= ValidationCompatibility.CmsBerEnvelope | ValidationCompatibility.CmsBerAttributes
                | ValidationCompatibility.CmsAbsentRsaParameters;
        if ((compatibility & ~allowed) != 0)
            throw new ArgumentOutOfRangeException(nameof(compatibility));
        if ((ushort)keyUsage > 0x1ff)
            throw new ArgumentOutOfRangeException(nameof(keyUsage));

        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_validation_size();
        nuint alignment = NativeCrypto.TC_FFI_validation_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("Trust validation is unavailable in this build.");
        using var storage = new NativeWorkspaceStorage(size, alignment);
        var workspace = storage.View();
        var utc = at.UtcDateTime;
        using var policies = new PinnedParts(trust.InitialPolicies.Span);
        fixed (NativeBytes* initial = policies.Descriptors)
        fixed (byte* input = encoded, oid = purpose)
        {
            var sources = new NativeTrust
            {
                Purpose = new(oid, purpose.Length), KeyUsage = (uint)keyUsage,
                Year = (uint)utc.Year, Month = (uint)utc.Month, Day = (uint)utc.Day,
                Hour = (uint)utc.Hour, Minute = (uint)utc.Minute, Second = (uint)utc.Second,
                Revocation = revocation, Compatibility = compatibility, PathFlags = (uint)trust.Exceptions
                    | (trust.BaselineRequirements
                        ? (uint)NativeConstants.X509PathBaselineRequirements : 0)
                    | (uint)trust.PolicyFlags
                    | (trust.AnchorLists ? (uint)HostConstants.TrustAnchorLists : 0),
                InitialPolicies = initial, InitialPolicyCount = (nuint)trust.InitialPolicies.Length
            };
            sources.SetMaxDepth(trust.MaxDepth);
            return NativeTrust.WithRecords(trust.Anchors, trust.Candidates, trust.Crls, sources,
                (input: new NativeBytes(input, encoded.Length), work, workspace, operation),
                static (state, records) =>
                {
                    // The native call charges this copy of the caller's budget.
                    nuint remaining = state.work;
                    return state.operation(state.input, records, &remaining, &state.workspace);
                });
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NativeTrust
{
    internal NativeBytes* Anchors;
    internal nuint AnchorCount;
    internal NativeBytes* Candidates;
    internal nuint CandidateCount;
    internal NativeBytes* Crls;
    internal nuint CrlCount;
    internal NativeBytes Purpose;
    internal uint KeyUsage, Year, Month, Day, Hour, Minute, Second;
    internal RevocationPolicy Revocation;
    internal ValidationCompatibility Compatibility;
    // Certificate check exceptions. Zero keeps every default check.
    internal uint PathFlags;
    internal nuint MaxDepth;
    internal uint HasMaxDepth;
    // Initial policy set of the target path. A zero count selects the default.
    internal NativeBytes* InitialPolicies;
    internal nuint InitialPolicyCount;

    // Zero is a depth limit, so presence has its own field.
    internal void SetMaxDepth(int? maxDepth)
    {
        if (maxDepth < 0)
            throw new ArgumentOutOfRangeException(nameof(maxDepth), "The depth limit is negative.");
        MaxDepth = (nuint)maxDepth.GetValueOrDefault();
        HasMaxDepth = maxDepth.HasValue ? 1u : 0u;
    }

    // Record pointers are borrowed for this call only. A static callback with explicit
    // state avoids allocating closures and keeps pin lifetimes identical for both APIs.
    internal delegate TResult RecordOperation<TState, TResult>(TState state, NativeTrust* records);

    internal static TResult WithRecords<TState, TResult>(ReadOnlySpan<ReadOnlyMemory<byte>> anchors,
        ReadOnlySpan<ReadOnlyMemory<byte>> candidates, ReadOnlySpan<ReadOnlyMemory<byte>> crls,
        NativeTrust records, TState state, RecordOperation<TState, TResult> operation)
    {
        using var anchorPins = new PinnedParts(anchors);
        using var candidatePins = new PinnedParts(candidates);
        using var crlPins = new PinnedParts(crls);
        fixed (NativeBytes* a = anchorPins.Descriptors)
        fixed (NativeBytes* c = candidatePins.Descriptors)
        fixed (NativeBytes* r = crlPins.Descriptors)
        {
            records.Anchors = a;
            records.AnchorCount = (nuint)anchors.Length;
            records.Candidates = c;
            records.CandidateCount = (nuint)candidates.Length;
            records.Crls = r;
            records.CrlCount = (nuint)crls.Length;
            return operation(state, &records);
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct CardCertificateRequest
{
    internal NativeBytes CardGuid, Ocsp;
    internal nuint MaxResponses, MaxCertificates;
    internal CardProfile Profile;
    internal CardKey KeyReference;
    internal uint TwicReaderPolicy;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CmsRequest
{
    internal NativeBytes ExpectedType, Signer;
    internal NativeBytes* Detached;
    internal nuint DetachedCount, SignerIndex;
    internal CmsAttributeOids AttributeOids;
    internal CmsOtherAttributes OtherAttributes;
    internal uint SignerKeyUsage, SigningCertificate;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeValidationReport
{
    internal nuint AnchorIndex, Remaining;
    internal uint RevocationChecked;
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_validation_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_validation_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_validate(NativeBytes encoded, NativeTrust* trust,
        nuint* work, NativeWorkspace* workspace, NativeValidationReport* report);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_chuid_profile(PivApplication application,
        CardProfile profile, uint pivLegacy, ChuidProfile* selected);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_credential_validate(NativeBytes card, CardProfile profile,
        NativeBytes chuid, ChuidProfile schema, uint twicReaderPolicy, NativeBytes biometric,
        PivCbeffFormat format, PivCmsKind signatureKind, uint requireCurrent, NativeBytes security,
        ushort* containers, NativeBytes* objects, nuint count, uint singleDigest, uint unsignedChuid,
        uint signingCertificate, NativeTrust* trust, nuint* work, NativeWorkspace* workspace, NativeValidationReport* report);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_certificate_validate(NativeBytes encoded,
        CardCertificateRequest* request, nuint* identifiers, nuint entries, NativeTrust* trust,
        nuint* work, NativeWorkspace* workspace, NativeValidationReport* report);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_validate(NativeBytes encoded, CmsRequest* request,
        NativeTrust* trust, nuint* work, NativeWorkspace* workspace, NativeValidationReport* report);
}
