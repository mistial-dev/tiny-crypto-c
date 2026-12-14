# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Equivalent operations for each guide, keyed by its Markdown filename stem.

Each entry gives a usage note, its reference section and a code fragment
using the inputs described there. Omitted languages have no matching example.
"""

FAMILY_TOPICS = frozenset({
    "README", "benchmarking", "benchmarks", "credential-reader", "esp32-p4",
    "flipper", "flipper-resources", "migration-2.0", "migration-3.0", "targets",
    "twic-replay", "verification", "configuration", "building", "testing", "ffi",
})

# These are the binding-specific guides linked from shared articles.
LANGUAGE_TOPICS = frozenset({
    "README-C", "cpp", "cpp-cms", "cpp-piv-objects", "cpp-scp-tdea", "cpp-scp03",
    "cpp-x509-validation", "python", "rust", "rust-reference", "rust-scp03", "rust-testing",
})

# Reuse the same guidance for related articles about one host API operation.
_CERTIFICATE = {
    "python": (
        "Pass DER bytes, a Trust object and a timezone-aware datetime at whole-second precision.",
        "/ffi/#certificate-and-cms-trust-validation",
        "report = crypto.validate_certificate(der, trust, at)",
    ),
    "dotnet": (
        "Supply a ValidationTrust and a DateTimeOffset. The default policy requires revocation evidence.",
        "/ffi/#certificate-and-cms-trust-validation",
        "var report = Validation.ValidateCertificate(der, trust, at);",
    ),
}
_CARD = {
    "rust": (
        "Check the certificate for the requested card profile and key. Verify live key possession separately.",
        "/rust-reference/#retained-card-certificates",
        "let report = context.validate_card_certificate(\n"
        "    request, &mut workspace, &mut budget, verify,\n)?;",
    ),
    "python": (
        "Validate a retained PIV card authentication certificate. Check live key possession separately.",
        "/ffi/#retained-card-certificates",
        "report = crypto.validate_card_certificate(\n"
        "    der, trust, at, profile=CardProfile.PIV,\n"
        "    key_reference=CardKey.CARD_AUTHENTICATION,\n"
        ")",
    ),
    "dotnet": (
        "Pass the profile and key reference from the card. For slot 9A, also provide the CHUID GUID.",
        "/ffi/#retained-card-certificates",
        "var report = Validation.ValidateCardCertificate(\n"
        "    der, trust, at, profile, keyReference, cardGuid);",
    ),
}
_TRUST = {
    "python": (
        "Supply trusted anchors, candidate issuers and CRLs as separate sequences of DER bytes.",
        "/ffi/#certificate-and-cms-trust-validation",
        "trust = Trust(anchors, candidates, crls)",
    ),
    "dotnet": (
        "Pass anchors, candidate issuers and CRLs as separate collections of DER records.",
        "/ffi/#certificate-and-cms-trust-validation",
        "var trust = new ValidationTrust(anchors, candidates, crls);",
    ),
}
_CMS = {
    "python": (
        "Validate attached CMS content against the expected content type OID, trust anchors and time.",
        "/ffi/#certificate-and-cms-trust-validation",
        "report = crypto.validate_cms(encoded, expected_type, trust, at)",
    ),
    "dotnet": (
        "Pass the expected content type OID and a ValidationTrust when checking an attached message.",
        "/ffi/#certificate-and-cms-trust-validation",
        "var report = Validation.ValidateCms(encoded, expectedType, trust, at);",
    ),
}
_SCP03 = {
    "python": (
        "Use the Scp03 client to check the card cryptogram before EXTERNAL AUTHENTICATE.",
        "/python/#scp03",
        "with scp.begin_host(config, host_challenge, card_challenge, cryptogram) as session:\n"
        "    command = session.external_authenticate(0x84, 3)\n"
        "    # Complete the exchange before leaving the block.",
    ),
    "dotnet": (
        "BeginHost verifies the card cryptogram. Dispose the session after the exchange.",
        "/ffi/#scp03",
        "using var session = Scp03Session.BeginHost(\n"
        "    config, hostChallenge, cardChallenge, cryptogram);",
    ),
}

_DIGEST = {
    "c": (
        "Hash a byte span into a fixed-size buffer. Read the digest only after TC_OK.",
        "/api/#hashes-and-key-derivation",
        "uint8_t digest[TC_SHA256_DIGESTLEN];\n"
        "TC_status status = TC_SHA256_digest(message, digest);",
    ),
    "cpp": (
        "Use the same hash object for each chunk. Check each status before reading the digest.",
        "/cpp/#quick-start",
        "tiny_crypto::SHA256 hash;\n"
        "auto status = hash.update(message);\n"
        "if (status == TC_OK)\n    status = hash.finish(digest);",
    ),
    "rust": (
        "Enable the sha256 feature and propagate failures with `?`.",
        "/rust-guide/#quick-start",
        'let digest = tiny_crypto_rust::hash::Sha256::digest(b"abc")?;',
    ),
    "python": (
        "Use an open Crypto instance to hash a bytes object.",
        "/python/#hash-and-verify",
        'digest = crypto.digest(Digest.SHA256, b"abc")',
    ),
    "dotnet": (
        "Hash UTF-8 bytes into a span on the stack. Use the returned length when reading the digest.",
        "/dotnet/#quick-start",
        "Span<byte> digest = stackalloc byte[32];\n"
        'int written = Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, digest);',
    ),
}

_C_CMS = (
    "For a policy requiring revocation evidence, require TC_CREDENTIAL_VALID and a nonzero checked flag.",
    "/validation/#validate-and-reuse-results",
    "uint8_t checked = 0;\n"
    "TC_credential_status status = TC_CMS_validate(&request, &context, &work, &checked);",
)

TOPICS = {
    "an10922": {
        "c": (
            "Pass an AES-128 master key and the application\u2019s diversification input. Wipe the derived key after use.",
            "/an10922/",
            "TC_status status = TC_AN10922_diversify(TC_AN10922_AES128, master, input, output);",
        ),
        "cpp": (
            "Keep the output key separate from the master key and diversification input.",
            "/cpp/#card-data-and-checksums",
            "auto status = tiny_crypto::an10922_diversify(TC_AN10922_AES128, master, input, output);",
        ),
        "rust": (
            "Select an10922-aes128 and supply a 16-byte key and a separate 16-byte output.",
            "/rust-reference/#key-derivation",
            "tiny_crypto_rust::kdf::an10922::Aes128::diversify_into(&master, &input, &mut output)?;",
        ),
        "python": (
            "Use a separate writable bytearray for the derived AES-128 card key.",
            "/ffi/#an10922-key-diversification",
            "output = bytearray(16)\n"
            "written = crypto.an10922_diversify_into(An10922Algorithm.AES128, master, data, output)",
        ),
        "dotnet": (
            "Supply 1 to 31 diversification bytes for AES-128 and clear the derived key after use.",
            "/ffi/#an10922-key-diversification",
            "int written = An10922.Diversify(An10922Algorithm.Aes128, master, data, output);",
        ),
    },
    "apdu": {
        "c": (
            "After TC_APDU_OK, inspect the card status word before using the response data.",
            "/apdu/#commands-and-responses",
            "TC_APDU_result status = TC_APDU_response_read(encoded, &response);",
        ),
        "cpp": (
            "Decode one complete response. Check the decoder status before inspecting the status word.",
            "/cpp/#one-shot-functions",
            "auto status = tiny_crypto::apdu_response_read(encoded, response);",
        ),
        "rust": (
            "The response borrows its data from the input. Check the card status separately.",
            "/rust-reference/#smart-card-apdus",
            "let response = tiny_crypto_rust::apdu::Response::parse(encoded)?;",
        ),
    },
    "api": _DIGEST,
    "cms": {
        "c": _C_CMS,
        "cpp": (
            "For a configured validation context, check both the result and the revocation coverage flag.",
            "/cpp-cms/#require-revocation-evidence",
            "auto status = tiny_crypto::validation::validate_cms(request, context, work, checked);",
        ),
        "rust": (
            "Parse the DER ContentInfo, then verify the signer and the path separately.",
            "/rust-reference/#cms-signeddata",
            "let message = tiny_crypto_rust::cms::read_signed_data_der(\n"
            "    encoded, limits, &mut frames, &mut work,\n)?;",
        ),
        **_CMS,
    },
    "crc": {
        "c": (
            "Initialize once per frame. For IEEE CRC-32, complement the register after the last successful update.",
            "/crc/",
            "uint32_t crc = TC_CRC32_INIT;\n"
            "TC_status status = TC_CRC32_update(&crc, chunk);",
        ),
        "cpp": (
            "Pass the running register by reference and check the status after each update.",
            "/cpp/#card-data-and-checksums",
            "auto status = tiny_crypto::crc32_update(crc, chunk);",
        ),
        "rust": (
            "Crc32 applies the standard final complement. DesfireCrc32 uses DESFire framing rules.",
            "/rust-reference/#hashes-and-checksums",
            "let mut crc = tiny_crypto_rust::checksum::Crc32::new();\n"
            "crc.update(chunk)?;\nlet checksum = crc.finalize();",
        ),
        "python": (
            "Carry the raw register between chunks. Apply the protocol's final complement once.",
            "/ffi/#transmission-checksums",
            "crc = crypto.crc32_update(crc, chunk)",
        ),
        "dotnet": (
            "Keep the uint register between calls and apply the protocol's final complement once.",
            "/ffi/#transmission-checksums",
            "crc = Crc.Update32(crc, chunk);",
        ),
    },
    "credential-validation": {
        "c": (
            "Validate the DER certificate with the configured trust sources. Check card identifiers and key possession separately.",
            "/validation/#validate-and-reuse-results",
            "TC_credential_status status = TC_X509_validate(der, &context, &work, &certificate);",
        ),
        "cpp": (
            "Check the certificate against the configured trust sources and policy. Use the result only after success.",
            "/cpp-cms/#validate-card-evidence",
            "auto status = tiny_crypto::validation::validate_certificate(\n"
            "    der, context, work, certificate);",
        ),
        **_CARD,
    },
    "der": {
        "c": (
            "Parse a complete AlgorithmIdentifier. Keep its bytes alive while reading the OID and parameters.",
            "/der/#quick-start",
            "TC_TLV_result status = TC_DER_algorithm_identifier(encoded, &algorithm);",
        ),
        "cpp": (
            "Pass the complete encoded AlgorithmIdentifier. Keep the input stable while using its fields.",
            "/cpp/#tlv-framing-and-der-values",
            "auto status = tiny_crypto::der::read_algorithm_identifier(encoded, algorithm);",
        ),
        "rust": (
            "Read one complete AlgorithmIdentifier. Its fields borrow the input slice.",
            "/rust-reference/#der-values-and-keys",
            "let algorithm = tiny_crypto_rust::der::algorithm_identifier(encoded)?;",
        ),
        "python": (
            "Use immutable bytes for the complete AlgorithmIdentifier.",
            "/ffi/#der-readers",
            "algorithm = crypto.der_algorithm_identifier(encoded)",
        ),
        "dotnet": (
            "Pass an encoded AlgorithmIdentifier and preserve the span while reading its fields.",
            "/ffi/#der-readers",
            "var algorithm = Der.ReadAlgorithmIdentifier(encoded);",
        ),
    },
    "drbg": {
        "c": (
            "Keep the instantiated generator alive until the last call through this random source.",
            "/drbg/#random-sources-for-other-apis",
            "TC_random_source source = TC_DRBG_random_source(&generator);",
        ),
        "cpp": (
            "Keep the generator alive for as long as a C API uses its random source.",
            "/drbg/#c",
            "auto source = generator.random_source();",
        ),
        "rust": (
            "Select drbg-hmac-sha256. The generator borrows your platform entropy source through reseeds.",
            "/rust-reference/#random-generation",
            "use tiny_crypto_rust::drbg::{hmac::Sha256, Options};\n"
            "let mut generator = Sha256::instantiate(entropy, Options::default())?;",
        ),
    },
    "ec": {
        "c": (
            "Verify a P-256 signature against a trusted public key. Accept only TC_EC_OK.",
            "/ec/#verify-a-signed-image-in-c",
            "TC_EC_result status = TC_ECDSA_verify_digest(\n"
            "    TC_EC_P256, key, digest, signature, &workspace, &work);",
        ),
        "cpp": (
            "Verify a precomputed digest with a P-256 public key, caller workspace and a work budget.",
            "/ec/#c",
            "auto status = tiny_crypto::ecdsa_verify_digest(\n"
            "    TC_EC_P256, key, digest, signature, workspace, work);",
        ),
        "rust": (
            "Use a trusted P-256 key and a fixed-width signature. Propagate verification failure.",
            "/rust-reference/#elliptic-curves",
            "tiny_crypto_rust::ec::p256::verify_prehashed(\n"
            "    &key, &digest, &signature, &mut workspace, &mut budget,\n)?;",
        ),
        "python": (
            "Supply the uncompressed SEC 1 key, digest and fixed-width r || s signature. Reject a false result.",
            "/python/#hash-and-verify",
            "valid = crypto.verify_ecdsa(Curve.P256, key, digest, signature)",
        ),
        "dotnet": (
            "Verify a P-256 digest with a fixed-width r || s signature. Reject a false result.",
            "/ffi/#digests-and-signature-verification",
            "bool valid = Ecdsa.VerifyDigest(EcCurve.P256, key, digest, signature);",
        ),
    },
    "examples": _DIGEST,
    "fascn": {
        "c": (
            "Pass the encoded FASC-N field. Check TC_TLV_OK before reading its decoded fields.",
            "/fascn/",
            "TC_TLV_result status = TC_FASCN_read(encoded, &fields);",
        ),
        "cpp": (
            "Read the 25-byte identifier and check for TC_TLV_OK before using the fields.",
            "/cpp/#card-data-and-checksums",
            "auto status = tiny_crypto::fascn::read(encoded, fields);",
        ),
        "rust": (
            "Decode the identifier into fields before applying credential policy.",
            "/rust-reference/#credential-identifiers-and-barcodes",
            "let fields = tiny_crypto_rust::credentials::fascn::Fascn::decode(encoded)?;",
        ),
        "python": (
            "Pass the 25-byte FASC-N value to the decoder.",
            "/ffi/#fasc-n-and-chuid-fields",
            "fields = crypto.fascn_read(encoded)",
        ),
        "dotnet": (
            "Pass the 25-byte identifier as a read-only span.",
            "/ffi/#fasc-n-and-chuid-fields",
            "var fields = Fascn.Read(encoded);",
        ),
    },
    "gzip": {
        "c": (
            "Provide a separate decoder workspace. Use the returned length only after TC_GZIP_OK.",
            "/gzip/#results",
            "TC_GZIP_result status = TC_GZIP_decode(compressed, &workspace, &work, output, &length);",
        ),
        "cpp": (
            "Reuse the decoder's workspace. Read only the reported bytes after TC_GZIP_OK.",
            "/gzip/#c",
            "auto status = decoder.decode(compressed, work, output, length);",
        ),
        "rust": (
            "Give Workspace::decode the full compressed input, enough output for all members and a work budget.",
            "/rust-reference/#gzip-decompression",
            "let decoded = workspace.decode(compressed, &mut output, &mut work)?;",
        ),
    },
    "hkdf": {
        "c": (
            "Pass one input key span to the extract-and-expand operation. The output buffer length sets the derived key length.",
            "/hkdf/#quick-start",
            "TC_status status = TC_HKDF_SHA256_derive(salt, &secret, 1, info, output);",
        ),
        "cpp": (
            "Supply the salt, secret and protocol context as byte spans. The output capacity sets the length.",
            "/cpp/#one-shot-functions",
            "auto status = tiny_crypto::hkdf_sha256_derive(salt, secret, info, output);",
        ),
        "rust": (
            "Select hkdf-sha256-derive and provide the output slice for both stages.",
            "/rust-reference/#key-derivation",
            "tiny_crypto_rust::kdf::hkdf::Sha256::derive_into(salt, ikm, info, output)?;",
        ),
        "python": (
            "Derive 32 bytes in one call. The intermediate key stays in native storage.",
            "/python/#hkdf-key-derivation",
            "key = crypto.hkdf_derive(Digest.SHA256, salt, ikm, info, 32)",
        ),
        "dotnet": (
            "The destination span determines how many bytes to derive.",
            "/ffi/#keys-and-authenticated-packets",
            "Hkdf.Derive(DigestAlgorithm.Sha256, salt, ikm, info, output);",
        ),
    },
    "lds": {
        "c": (
            "Read the DER Security Object under explicit limits. Authenticate the enclosing CMS signature separately.",
            "/lds/#parsing",
            "TC_TLV_result status = TC_LDS_read(der, &limits, frames, &work, &object);",
        ),
        "cpp": (
            "Use lds::read for the DER object or lds::read_content for its CMS OCTET STRING.",
            "/cpp/#credential-readers-and-validation",
            "auto status = tiny_crypto::lds::read(der, limits, frames, work, object);",
        ),
        "rust": (
            "Pass frames and a work budget when reading the complete DER object.",
            "/rust-reference/#lds-security-objects",
            "let object = tiny_crypto_rust::lds::SecurityObject::read_der(\n"
            "    der, limits, &mut frames, &mut work,\n)?;",
        ),
        "python": (
            "Read the DER object with explicit parsing limits. Authenticate its enclosing CMS signature separately.",
            "/ffi/#lds-security-objects",
            "object_view = crypto.lds_read(der, limits)",
        ),
        "dotnet": (
            "Use Read for DER or ReadContent for the enclosing OCTET STRING.",
            "/ffi/#lds-security-objects",
            "var securityObject = LdsSecurityObject.Read(der, limits);",
        ),
    },
    "md5": {
        "c": (
            "For a legacy download checksum, hash the exact downloaded bytes. Authenticate the download separately.",
            "/md5/",
            "uint8_t output[TC_MD5_DIGESTLEN];\n"
            "TC_status status = TC_MD5_digest(data, output);",
        ),
        "cpp": (
            "Use the 16-byte digest for legacy download checksums. Authenticate the download separately.",
            "/cpp/#one-shot-functions",
            "auto status = tiny_crypto::MD5::digest(data, output);",
        ),
        "rust": (
            "Select md5-oneshot to reproduce a published legacy checksum.",
            "/rust-reference/#hashes-and-checksums",
            "let checksum = tiny_crypto_rust::hash::Md5::digest(data)?;",
        ),
        "python": (
            "Pass the exact downloaded bytes, including the original line endings.",
            "/ffi/#call-the-abi",
            "checksum = crypto.digest(Digest.MD5, data)",
        ),
        "dotnet": (
            "Compare the 16-byte legacy checksum only after receiving the whole file.",
            "/ffi/#digests-and-signature-verification",
            "int written = Digest.Compute(DigestAlgorithm.Md5, data, output);",
        ),
    },
    "osdp-sc": {
        "c": (
            "Calculate the ciphertext length before encoding the frame length covered by the MAC.",
            "/osdp-sc/#results",
            "TC_OSDP_SC_result status = TC_OSDP_SC_ciphertext_size(length, &padded);",
        ),
        "cpp": (
            "Compute the padded payload length before building the authenticated prefix.",
            "/cpp/#one-shot-functions",
            "auto status = tiny_crypto::osdp_ciphertext_size(length, padded);",
        ),
        "rust": (
            "Enable osdp-sc and query the padded payload length before encoding the frame.",
            "/rust-guide/#find-the-operation-you-need",
            "let padded = tiny_crypto_rust::osdp_sc::ciphertext_size(length)?;",
        ),
        "python": (
            "Use the Osdp client to measure the ciphertext before forming the frame prefix.",
            "/python/#osdp-secure-channel",
            "padded = osdp.ciphertext_size(len(plaintext))",
        ),
        "dotnet": (
            "Compute the ciphertext length before encoding the bytes covered by the MAC.",
            "/ffi/#osdp-secure-channel",
            "int padded = OsdpSecureChannel.CiphertextSize(plaintext.Length);",
        ),
    },
    "piv-card": {
        "c": (
            "Read the Discovery Object under the chosen application profile. Check TC_TLV_OK before using its fields.",
            "/piv-card/#card-object-readers",
            "TC_TLV_result status = TC_PIV_discovery_read(encoded, profile, &discovery);",
        ),
        "cpp": (
            "Read a Discovery Object under the selected profile. Check for TC_TLV_OK before using its fields.",
            "/cpp-piv-objects/#reading-a-card",
            "auto status = tiny_crypto::piv::read_discovery(encoded, profile, discovery);",
        ),
        "rust": (
            "Decode a Discovery Object read from the card using the selected application profile.",
            "/rust-reference/#piv-and-twic-cards",
            "let discovery = tiny_crypto_rust::piv::objects::Discovery::read(encoded, profile)?;",
        ),
        "python": (
            "Read the wrapped PIV CHUID from captured bytes. Authenticate its signature separately.",
            "/ffi/#fasc-n-and-chuid-fields",
            "chuid = crypto.chuid(encoded, ChuidProfile.PIV)",
        ),
        "dotnet": (
            "Decode a wrapped PIV CHUID. Keep the input stable while reading its fields.",
            "/ffi/#fasc-n-and-chuid-fields",
            "var chuid = Chuid.Read(encoded, ChuidProfile.Piv);",
        ),
    },
    "piv-card-check": {
        "c": (
            "Check the call status, then apply your acceptance policy to each required result in the report.",
            "/piv-card-check/#flow",
            "TC_PIV_result status = TC_PIV_card_check(&request, &workspace, &work, &report);",
        ),
        "cpp": (
            "Check the returned result and apply the required checks to the inventory report.",
            "/cpp/#ownership-of-other-classes",
            "auto status = tiny_crypto::piv_card_check(request, workspace, work, report);",
        ),
        **_CARD,
    },
    "piv-cvc": {
        "c": (
            "Require TC_CREDENTIAL_VALID before using the CVC. Keep its encoded bytes alive through key confirmation.",
            "/piv-cvc/#signer-trust-and-revocation",
            "TC_credential_status status = TC_PIV_CVC_validate(\n"
            "    &request, &context, &point, &work, &cvc);",
        ),
        "cpp": (
            "Validate the card-verifiable certificate, then confirm the session keys separately.",
            "/cpp-cms/#validate-card-evidence",
            "auto status = tiny_crypto::validation::validate_cvc(request, context, point, work, cvc);",
        ),
        "rust": (
            "Pass a trusted signer to ResponseAuthentication and verify the CVC chain during key confirmation.",
            "/piv-sm/#rust-sessions",
            "let signer = tiny_crypto_rust::piv::cvc::TrustedSigner::for_validated_certificate(&certificate);",
        ),
    },
    "piv-sm": {
        "c": (
            "Zero-initialize each session. Clear it with TC_PIV_SM_clear when the card leaves the reader.",
            "/piv-sm/#objects-and-storage",
            "TC_PIV_SM session = {0};\n"
            "TC_PIV_SM_workspace workspace;",
        ),
        "cpp": (
            "Declare the session before the link so the link can clear it during destruction.",
            "/piv-sm/#c",
            "tiny_crypto::PIVSM session;\ntiny_crypto::PIVLink link;",
        ),
        "rust": (
            "Use Link::with_secure_messaging to bound the session to a closure and clear its keys on exit.",
            "/piv-sm/#rust-sessions",
            "let result = link.with_secure_messaging(\n"
            "    suite, &host_id, &mut entropy, scratch, validate, run,\n)?;",
        ),
    },
    "rsa": {
        "c": (
            "Pass the digest and PKCS #1 v1.5 options with the matching hash. Accept only TC_RSA_OK.",
            "/rsa/#verification",
            "TC_RSA_result status = TC_RSA_verify_v15_digest(\n"
            "    &key, &v15, digest, signature, &workspace, &work);",
        ),
        "cpp": (
            "Verify a PKCS #1 v1.5 digest with the chosen hash parameters and caller-owned workspace.",
            "/rsa/#c11",
            "auto status = tiny_crypto::rsa_verify_v15_digest(\n"
            "    key, v15, digest, signature, workspace, work);",
        ),
        "rust": (
            "Select rsa2048-pkcs1v15-verify-sha256 and pass the digest and signature as fixed-size arrays.",
            "/rust-reference/#pkcs-1-v15",
            "tiny_crypto_rust::rsa::rsa2048::pkcs1v15::Sha256::verify(\n"
            "    &key, &digest, &signature, &mut scratch, &mut work,\n)?;",
        ),
        "python": (
            "Pass minimal unsigned big-endian key components. Reject a false result.",
            "/python/#rsa-verification",
            "valid = crypto.verify_rsa_v15(Digest.SHA256, modulus, exponent, digest, signature)",
        ),
        "dotnet": (
            "Verify the SHA-256 digest with a PKCS #1 v1.5 signature. Reject a false result.",
            "/ffi/#digests-and-signature-verification",
            "bool valid = Rsa.VerifyV15Digest(\n"
            "    DigestAlgorithm.Sha256, modulus, exponent, digest, signature);",
        ),
    },
    "scp": {
        "c": (
            "Use the session MAC key and both challenges to verify the card cryptogram before EXTERNAL AUTHENTICATE.",
            "/scp/#local-scp03-exchange",
            "TC_SCP_result status = TC_SCP03_card_cryptogram_verify(\n"
            "    mac, mode, challenges.host, challenges.card, cryptogram);",
        ),
        "cpp": (
            "Supply separate host and card challenges from the same exchange to check the card cryptogram.",
            "/cpp-scp03/#checking-a-card-cryptogram",
            "auto status = tiny_crypto::scp03::verify_card_cryptogram(mac, mode, challenges, cryptogram);",
        ),
        "rust": (
            "Use the derived command MAC key to check the card cryptogram before EXTERNAL AUTHENTICATE.",
            "/rust-scp03/#verify-a-card-cryptogram",
            "use tiny_crypto_rust::scp03::primitives::verify_card_cryptogram;\n"
            "verify_card_cryptogram(keys.command_mac_key(), challenges, cryptogram)?;",
        ),
        **_SCP03,
    },
    "tlv": {
        "c": (
            "Encode a definite-length ISO 7816 element. Read the byte count only after TC_TLV_OK.",
            "/tlv/#construct-a-definite-length-element",
            "TC_TLV_result status = TC_TLV_encode(tag, value, TC_TLV_ISO7816, output, &written);",
        ),
        "cpp": (
            "Encode the tag and value into a separate buffer. Use written only after TC_TLV_OK.",
            "/cpp/#tlv-framing-and-der-values",
            "auto status = tiny_crypto::tlv::encode(tag, value, TC_TLV_ISO7816, output, written);",
        ),
        "rust": (
            "Encode a definite-length object and use the returned portion of the output buffer.",
            "/rust-reference/#tlv-framing",
            "let encoded = tiny_crypto_rust::tlv::Iso7816::encode(tag, value, &mut output)?;",
        ),
        "python": (
            "Use the ISO 7816 profile for a card data object with an encoded tag.",
            "/ffi/#definite-length-tlv-encoding",
            "encoded = crypto.tlv_encode(TlvProfile.ISO7816, tag, value)",
        ),
        "dotnet": (
            "Pass a destination span and consume only the indicated prefix.",
            "/ffi/#definite-length-tlv-encoding",
            "int written = Tlv.Encode(TlvProfile.Iso7816, tag, value, destination);",
        ),
    },
    "twic-barcode": {
        "c": (
            "Find the ID subfile in the barcode payload. Keep the original bytes alive while reading the subfile.",
            "/twic-barcode/#reading-the-privacy-key",
            "TC_TLV_result status = TC_AAMVA_subfile_find(payload, \"ID\", &subfile);",
        ),
        "cpp": (
            "Find the ID subfile in the AAMVA payload before extracting individual fields.",
            "/cpp/#card-data-and-checksums",
            'auto status = tiny_crypto::aamva::find_subfile(payload, "ID", subfile);',
        ),
        "rust": (
            "The returned subfile borrows the payload. Handle an absent designator separately.",
            "/rust-reference/#credential-identifiers-and-barcodes",
            'let subfile = tiny_crypto_rust::credentials::aamva::find_subfile(payload, b"ID")?;',
        ),
        "python": (
            "Check for None before looking up fields in the ID subfile.",
            "/ffi/#aamva-barcode-fields",
            'subfile = crypto.aamva_find_subfile(payload, b"ID")',
        ),
        "dotnet": (
            "Read the returned span only when TryFindSubfile succeeds.",
            "/ffi/#aamva-barcode-fields",
            'bool found = Aamva.TryFindSubfile(payload, "ID"u8, out var subfile);',
        ),
    },
    "twic-ccl": {
        "c": (
            "Bound the CSV scan. Check TC_TWIC_CCL_OK before reading the result and verify list freshness separately.",
            "/twic-ccl/#reading-and-lookup",
            "TC_TWIC_CCL_result status = TC_TWIC_CCL_contains(csv, fascn, max_records, &listed);",
        ),
        "cpp": (
            "Check status before using the membership flag. Authenticate the list and check freshness separately.",
            "/cpp/#twic-canceled-card-lists",
            "auto status = tiny_crypto::twic_ccl::contains(csv, fascn, max_records, listed);",
        ),
        "rust": (
            "Bound the number of CSV records examined. Membership and freshness are separate checks.",
            "/rust-reference/#twic-canceled-card-lists",
            "let listed = tiny_crypto_rust::twic_ccl::contains(csv, &fascn, max_records)?;",
        ),
        "python": (
            "A false result means the identifier is absent from this list. Check publication age separately.",
            "/ffi/#twic-canceled-card-lists",
            "listed = crypto.twic_ccl_contains(csv, fascn, max_records)",
        ),
        "dotnet": (
            "Use a bounded record count for CSV lookup. Verify freshness with TwicCcl.IsFresh.",
            "/ffi/#twic-canceled-card-lists",
            "bool listed = TwicCcl.Contains(csv, fascn, maxRecords);",
        ),
    },
    "validation": {
        "c": _C_CMS,
        "cpp": (
            "Require TC_CREDENTIAL_VALID and a nonzero checked flag for full revocation coverage.",
            "/cpp-cms/#require-revocation-evidence",
            "auto status = tiny_crypto::validation::validate_cms(request, context, work, checked);",
        ),
        "rust": (
            "Use the same validation context for certificate and CMS checks. Charge both to the signature budget.",
            "/rust-reference/#composed-certificate-and-cms-validation",
            "let report = context.validate_cms(request, &mut workspace, &mut budget, verify)?;",
        ),
        **_CMS,
    },
    "x509-crl": {
        "c": (
            "Parse the DER list. Verify its issuer, signature and freshness before using the entries.",
            "/x509-revocation/#freshness",
            "TC_TLV_result status = TC_X509_crl_read(encoded, &limits, frames, &work, &list);",
        ),
        "cpp": (
            "Read a DER revocation list. Verify its signature and issuer before relying on the entries.",
            "/cpp/#x509-certificate-and-crl-readers",
            "auto status = tiny_crypto::x509::read_crl(encoded, limits, frames, work, list);",
        ),
        "rust": (
            "The list borrows the DER. Keep it alive while iterating through the revoked serials.",
            "/rust-reference/#x509-certificate-revocation-lists",
            "let list = tiny_crypto_rust::x509::read_revocation_list(\n"
            "    der, limits, &mut frames, &mut work,\n)?;",
        ),
        **_TRUST,
    },
    "x509-crypto": {
        "c": (
            "Verify the signature with the issuer\u2019s key and the selected provider. Validate the path separately.",
            "/x509-crypto/",
            "TC_X509_signature_result status = TC_X509_signature_verify(\n"
            "    &certificate, &key, &provider, &work);",
        ),
        "cpp": (
            "Verify the certificate signature with the issuer's public key. Check path constraints separately.",
            "/cpp-x509-validation/#signatures-and-names",
            "auto status = tiny_crypto::x509::verify_signature(certificate, key, provider, work);",
        ),
        "rust": (
            "Pass a verifier for the signature algorithms you accept and charge its work to the same budget.",
            "/rust-reference/#x509-signature-providers",
            "tiny_crypto_rust::x509::verify_certificate(\n"
            "    &certificate, &issuer, &mut budget, verify,\n)?;",
        ),
    },
    "x509-ocsp": {
        "c": (
            "Use the issuer from the validated path. Inspect the reported certificate status and responder authorization.",
            "/x509-ocsp/#verifying-a-response",
            "TC_TLV_result status = TC_X509_ocsp_response_verify(&query, &validation, &work, &report);",
        ),
        "cpp": (
            "Supply the issuer from a validated path. Inspect the status and any delegated responder checks in the report.",
            "/cpp-x509-validation/#revocation-evidence",
            "auto status = tiny_crypto::x509::verify_ocsp_response(query, validation, work, report);",
        ),
        "rust": (
            "Limit parsing to one single response here. Verify the response before using its status.",
            "/rust-reference/#ocsp-requests-and-responses",
            "let response = tiny_crypto_rust::x509::ocsp::read_response(\n"
            "    der, limits, &mut frames, 1, &mut work,\n)?;",
        ),
        "python": (
            "Pass issuer-only OCSP evidence for the PIV card authentication certificate. Include issuer CRLs in trust.",
            "/ffi/#retained-card-certificates",
            "report = crypto.validate_card_certificate(\n"
            "    der, trust, at, profile=CardProfile.PIV,\n"
            "    key_reference=CardKey.CARD_AUTHENTICATION, ocsp=response, max_responses=1,\n)",
        ),
        "dotnet": (
            "Supply issuer-only OCSP evidence for slot 9E. Keep CRL coverage for issuer certificates.",
            "/ffi/#retained-card-certificates",
            "var report = Validation.ValidateCardCertificate(\n"
            "    der, trust, at, CardProfile.Piv, CardKey.CardAuthentication,\n"
            "    ocsp: response, maxResponses: 1);",
        ),
    },
    "x509-path": {
        "c": (
            "Check an ordered chain against a separate trusted anchor. Use the report only after TC_X509_PATH_VALID.",
            "/x509-path/#inputs",
            "TC_X509_path_status status = TC_X509_path_validate(\n"
            "    chain, count, &anchor, &options, &scratch, &report);",
        ),
        "cpp": (
            "Pass the ordered chain and a separately trusted anchor. Check the result before reading the report.",
            "/cpp-x509-validation/#validate-an-ordered-path",
            "auto status = tiny_crypto::x509::validate_path(\n"
            "    chain, count, anchor, options, scratch, report);",
        ),
        "rust": (
            "Size the path workspace for the chain and policy limits. The workspace borrows the storage.",
            "/x509-path/#validate-a-chain-in-rust",
            "let workspace = tiny_crypto_rust::x509::path::PathWorkspace::new(capacity, &mut storage)?;",
        ),
        **_CERTIFICATE,
    },
    "x509-revocation": {
        "c": (
            "Require an explicit good decision. A successful call can also report a revoked certificate.",
            "/x509-revocation/#results",
            "TC_TLV_result status = TC_X509_path_check_revocation(\n"
            "    chain, count, &options, &scratch, &work, &report);\n"
            "int good = status == TC_TLV_OK && report.status == TC_X509_REVOCATION_GOOD;",
        ),
        "cpp": (
            "A revoked certificate can return TC_OK. Require an explicit good decision for the whole path.",
            "/cpp-x509-validation/#revocation-evidence",
            "auto status = tiny_crypto::x509::check_revocation(\n"
            "    chain, count, options, scratch, work, report);\n"
            "bool good = status == TC_OK && report.status == TC_X509_REVOCATION_GOOD;",
        ),
        "rust": (
            "Check the held path against the CRL index. Require Decision::Good before accepting it.",
            "/x509-revocation/#rust",
            "let decision = path.check_crls(&crls, &options, scratch, &mut budget, verify)?;",
        ),
        **_CERTIFICATE,
    },
    "x509-store": {
        "c": (
            "On TC_TLV_OK, hold the snapshot through the last record access and release it with TC_X509_store_release.",
            "/x509-store/#reader-lifetimes",
            "TC_X509_store_snapshot *reader = NULL;\n"
            "TC_TLV_result status = TC_X509_store_acquire(&store, &reader);",
        ),
        "cpp": (
            "A StoreReader pins the published snapshot on success. Handle TC_TLV_END for an empty store.",
            "/cpp-x509-validation/#stores-and-discovery",
            "auto status = store.acquire(reader);",
        ),
        "rust": (
            "An empty store returns None. Keep the reader alive while using its records.",
            "/x509-store/#rust",
            "let reader = store.acquire()?;",
        ),
    },
    "x509-trust-anchors": {
        "c": (
            "Build an anchor from a certificate you already trust. Keep its DER alive while using the record.",
            "/x509-trust-anchors/#build-an-anchor-from-a-certificate",
            "TC_TLV_result status = TC_X509_store_anchor_from_certificate(\n"
            "    &cert, &limits, &scratch, &anchor);",
        ),
        "cpp": (
            "Build a store record from a certificate you already trust. Retain the DER for the record's lifetime.",
            "/cpp-x509-validation/#stores-and-discovery",
            "auto status = tiny_crypto::x509::anchor_from_certificate(cert, limits, scratch, anchor);",
        ),
        "rust": (
            "Iterate to the end of the anchor list to check all entries. Keep the DER alive while using the records.",
            "/x509-trust-anchors/#read-anchors-in-rust",
            "let anchors = tiny_crypto_rust::x509::trust_anchor::TrustAnchors::new(\n"
            "    der, limits, &mut workspace,\n)?;",
        ),
        **_TRUST,
    },
}
