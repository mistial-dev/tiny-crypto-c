// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Host ABI result carried by protocol and validation exceptions.</summary>
public enum NativeStatus : int
{
    /// <summary>Success.</summary>
    Ok = HostConstants.Ok,
    /// <summary>A caller argument is invalid.</summary>
    Argument = HostConstants.Argument,
    /// <summary>A resource limit was reached.</summary>
    Limit = HostConstants.Limit,
    /// <summary>The library build lacks the operation.</summary>
    Unsupported = HostConstants.Unsupported,
    /// <summary>An encoding or verification check failed.</summary>
    Invalid = HostConstants.Invalid,
    /// <summary>A native operation failed.</summary>
    Error = HostConstants.Error,
    /// <summary>The current phase does not allow the call.</summary>
    State = HostConstants.State,
    /// <summary>Authentication failed.</summary>
    Auth = HostConstants.Auth,
    /// <summary>Input or output failed.</summary>
    Io = HostConstants.Io,
    /// <summary>No further item.</summary>
    End = HostConstants.End,
    /// <summary>More input is needed.</summary>
    More = HostConstants.More,
    /// <summary>Another step is needed.</summary>
    InProgress = HostConstants.InProgress,
    /// <summary>The operation was cancelled.</summary>
    Cancelled = HostConstants.Cancelled,
    /// <summary>The card reported a status word.</summary>
    CardStatus = HostConstants.CardStatus,
    /// <summary>A policy refused the request.</summary>
    Refused = HostConstants.Refused,
    /// <summary>The entropy source failed.</summary>
    Entropy = HostConstants.Entropy,
    /// <summary>A certificate is revoked.</summary>
    Revoked = HostConstants.Revoked,
    /// <summary>Required evidence is unavailable.</summary>
    Unavailable = HostConstants.Unavailable,
    /// <summary>Evidence or state is out of date.</summary>
    Stale = HostConstants.Stale,
    /// <summary>A checksum differs.</summary>
    ChecksumMismatch = HostConstants.ChecksumMismatch,
    /// <summary>An output callback failed.</summary>
    SinkError = HostConstants.SinkError,
    /// <summary>An input callback failed.</summary>
    SourceError = HostConstants.SourceError,
    /// <summary>A responder does not know the certificate.</summary>
    RevocationUnknown = HostConstants.RevocationUnknown,
}

/// <summary>GlobalPlatform security level of a secure channel session.</summary>
[Flags]
public enum ScpSecurityLevel : int
{
    /// <summary>No message protection.</summary>
    None = 0,
    /// <summary>Command MAC.</summary>
    CommandMac = NativeConstants.ScpSecurityCMac,
    /// <summary>Command encryption.</summary>
    CommandEncryption = NativeConstants.ScpSecurityCEncryption,
    /// <summary>Response MAC.</summary>
    ResponseMac = NativeConstants.ScpSecurityRMac,
    /// <summary>Response encryption.</summary>
    ResponseEncryption = NativeConstants.ScpSecurityREncryption
}

/// <summary>Properties of a PIV catalog object.</summary>
[Flags]
public enum PivCatalogFlags : int
{
    /// <summary>No property.</summary>
    None = 0,
    /// <summary>The object holds secret data.</summary>
    Secret = NativeConstants.PivObjectSecret
}

/// <summary>Uses a trust anchor record allows beyond certificate issuance.</summary>
[Flags]
public enum AnchorUsage : int
{
    /// <summary>No additional use.</summary>
    None = 0,
    /// <summary>The anchor key may sign CRLs.</summary>
    CrlSign = NativeConstants.X509AnchorUsageCrlSign
}

/// <summary>Certificate path controls that an anchor record replaces.</summary>
[Flags]
public enum AnchorReplacedControls : int
{
    /// <summary>The certificate controls apply.</summary>
    None = 0,
    /// <summary>The policy set.</summary>
    PolicySet = NativeConstants.X509AnchorReplacedPolicySet,
    /// <summary>The policy flags.</summary>
    PolicyFlags = NativeConstants.X509AnchorReplacedPolicyFlags,
    /// <summary>The name constraints.</summary>
    Names = NativeConstants.X509AnchorReplacedNames,
    /// <summary>The path length limit.</summary>
    PathLength = NativeConstants.X509AnchorReplacedPathLen
}

/// <summary>Public key family of a parsed trust anchor.</summary>
public enum PublicKeyType : int
{
    /// <summary>Unrecognised key.</summary>
    Unknown = NativeConstants.KeyUnknown,
    /// <summary>RSA.</summary>
    Rsa = NativeConstants.KeyRsa,
    /// <summary>RSASSA-PSS.</summary>
    RsaPss = NativeConstants.KeyRsaPss,
    /// <summary>Elliptic curve.</summary>
    Ec = NativeConstants.KeyEc,
    /// <summary>DSA.</summary>
    Dsa = NativeConstants.KeyDsa,
    /// <summary>Ed25519.</summary>
    Ed25519 = NativeConstants.KeyEd25519,
    /// <summary>Ed448.</summary>
    Ed448 = NativeConstants.KeyEd448,
    /// <summary>X25519.</summary>
    X25519 = NativeConstants.KeyX25519,
    /// <summary>X448.</summary>
    X448 = NativeConstants.KeyX448,
    /// <summary>ML-DSA-44.</summary>
    MlDsa44 = NativeConstants.KeyMlDsa44,
    /// <summary>ML-DSA-65.</summary>
    MlDsa65 = NativeConstants.KeyMlDsa65,
    /// <summary>ML-DSA-87.</summary>
    MlDsa87 = NativeConstants.KeyMlDsa87,
}
