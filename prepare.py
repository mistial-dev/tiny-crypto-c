# SPDX-License-Identifier: GPL-2.0-or-later
"""Build Starlight content from a library checkout and binding guides."""

from functools import lru_cache

import constants
from descriptions import DESCRIPTIONS
from editorial import ARTICLES, PACKAGES, PRACTICE, SHARED, TITLES, metadata, path as route_path
import native
from lesson import STREAM_CALLS
import json
from pathlib import Path
import posixpath
import re
import subprocess
import sys

from catalog import CHAPTERS, TUTORIALS, TUTORIAL_SECTIONS, CPP_SECTIONS, TASKS, FAMILY_TOPICS, LANGUAGE_TOPICS, UPCOMING_TOPICS

LIB = Path(sys.argv[1]).resolve()
REV = subprocess.check_output(["git", "-C", LIB, "rev-parse", "HEAD"], text=True).strip()
REPO = "https://github.com/mistial-dev/tiny-crypto-c"
SITE_REV = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
OUT = Path("src/content/docs")
LANG = {"c": "C", "cpp": "C++", "rust": "Rust", "python": "Python", "dotnet": ".NET"}
CHAPTER = {stem: slug for group in CHAPTERS.values()
           for slug, (_, stems) in group.items() for stem in stems}
OPS = set(CHAPTER)
missing = []
docs = {p.stem: p.read_text() for p in (LIB / "docs").glob("*.md")}
# Keep the native reference sections alongside executable tutorials.
tutorials = set(TUTORIALS)
library_guides = (OPS - tutorials) | {"ec", "rsa", "hkdf", "cms", "drbg", "lds"} | FAMILY_TOPICS | LANGUAGE_TOPICS
unknown = docs.keys() ^ (library_guides | (UPCOMING_TOPICS & docs.keys()))
if unknown:
    raise ValueError(f"Classify missing or new guides: {unknown}")

routes = {f"docs/{s}.md": s.replace(".", "-") for s in docs}
routes.update({"README.md": "index", "docs/README.md": "guide",
               "docs/README-C.md": "c", "docs/rust.md": "rust-guide",
               "bindings/rust/README.md": "rust", "bindings/dotnet/README.md": "dotnet"})
titles = {}


def resolve(url, source, language):
    url = url.replace("https://tiny-crypto.mistial.dev/", "/", 1)
    if url.startswith(("#", "mailto:")):
        return url
    if url.startswith(REPO + "/blob/master/"):
        url = url.split("/blob/master/", 1)[1]
        source = ""
    if "://" in url:
        return url
    path, _, fragment = url.partition("#")
    file = posixpath.normpath(posixpath.join(posixpath.dirname(source), path)).lstrip("/")
    slug = routes.get(file)
    if slug is None:
        if path.startswith("/"):
            slug = path.strip("/")
        else:
            kind = "tree" if path.endswith("/") else "blob"
            return f"{REPO}/{kind}/{REV}/{file}" + ("#" + fragment if fragment else "")
    if slug == "piv-sm" and fragment == "rust-sessions":
        return "/rust/piv-sm/#rust-sessions"
    if slug in OPS:
        target = language or "c"
        if fragment or not supported(target, slug):
            target = "c"
        slug = f"{target}/{slug}"
    prefix, _, stem = slug.partition("/")
    if prefix in LANG and stem in CHAPTER:
        slug = f"{prefix}/{CHAPTER[stem]}"
        if not fragment and stem != CHAPTER[stem]:
            fragment = stem
    base = "/" if slug in ("index", "") else f"/{slug}/"
    return base + ("#" + fragment if fragment else "")


def write(slug, text, source="", language="", links=""):
    text = re.sub(r"^<!-- .*?-->\s*|^\[!\[.*$", "", text, flags=re.M).strip()
    title, body = text.split("\n", 1)
    if not title.startswith("# ") or slug in titles:
        raise ValueError((slug, title))
    titles[slug] = TITLES.get(slug, title[2:].replace("`", ""))
    parts = re.split(r"(^```.*?^```[^\n]*)", body, flags=re.M | re.S)
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r"(\]\(|^\[[^\]]+\]: +)([^\s)]+)",
                          lambda m: m[1] + resolve(m[2], source, language), parts[i], flags=re.M)
    page = OUT / (slug + ".md")
    page.parent.mkdir(parents=True, exist_ok=True)
    description = DESCRIPTIONS[slug] if "/" in slug else SHARED[slug]
    front = metadata(slug, titles[slug], description, LANG, f"{REV}:{SITE_REV}")
    page.write_text(front + "\n\n" + links + "\n\n" + "".join(parts).strip() + "\n")


def body(text):
    return re.sub(r'^# .*?\n', '', re.sub(r'<!-- SPDX-.*?-->', '', text).strip()).strip()


def cpp_reference(stem):
    source, heading = CPP_SECTIONS[stem]
    text = docs[source].split("\n## " + heading + "\n", 1)[1].split("\n## ", 1)[0]
    return heading, text


def material(lang, stem):
    path = Path(f"guides/{lang}/{stem}.md")
    if stem == "constants":
        return constants.constants(LIB, lang)
    if stem == "operations":
        links = " · ".join(f"[{label}](/{lang}/{slug}/)"
                           for slug, (label, _) in TUTORIALS.items())
        guide = native.operations(LIB, lang) if lang in ("c", "cpp") else body(path.read_text())
        return links + "\n\n" + guide
    if path.exists():
        text = body(path.read_text())
    elif lang == "c":
        text = body(native.key_wrap_guide(LIB) if stem == "aes-kw" else docs[stem])
    elif lang == "cpp":
        _, text = cpp_reference(stem)
    else:
        raise ValueError(f"Missing {path}")
    if stem == "twic-barcode":
        code = example_code(lang, text)
        for field in ("ID00310015", "DAA", "DAB", "DAC"):
            if field not in code:
                raise ValueError(f"Missing barcode field check for {field} in {path}")
    if stem == "x509-extensions":
        code = example_code(lang, text)
        calls = {
            "c": tuple("TC_X509_" + op for op in (
                "name_init", "rdn_next", "rdn_attributes_init", "attribute_next",
                "extensions_init", "extension_next", "policies_init", "policy_next",
                "policy_qualifiers_init", "policy_qualifier_next", "policy_mappings_init",
                "policy_mapping_next", "general_names_init", "general_names_contents_init",
                "general_name_next", "general_subtrees_init", "general_subtree_next")),
            "cpp": (".init_contents",),
            "rust": ("DistinguishedName::new", ".attributes", "Extensions::new", "Policies::new",
                     "PolicyQualifiers::new", "PolicyMappings::new", "GeneralNames::new",
                     "GeneralNames::from_contents", "GeneralSubtrees::from_contents"),
            "python": ("x509_rdns", "x509_rdn_attributes", "x509_extensions", "x509_policies",
                       "x509_policy_qualifiers", "x509_policy_mappings", "x509_general_names",
                       "x509_general_names_contents", "x509_general_subtrees"),
            "dotnet": ("ReadRdns", "ReadAttributes", "ReadExtensions", "ReadPolicies",
                       "ReadPolicyQualifiers", "ReadPolicyMappings", "ReadGeneralNames",
                       "ReadGeneralNamesContents", "ReadSubtrees"),
        }
        if lang == "cpp":
            for reader in ("Name", "Attribute", "Extension", "Policy", "PolicyQualifier",
                           "PolicyMapping", "GeneralName", "GeneralSubtree"):
                names = re.findall(rf"\b{reader}Reader\s+(\w+)", code)
                if not any(f"{name}.init(" in code and f"{name}.next(" in code for name in names):
                    raise ValueError(f"Missing {reader}Reader iteration in {path}")
        for call in calls[lang]:
            if call + "(" not in code:
                raise ValueError(f"Missing {call} example in {path}")
    if stem == "x509-crypto":
        text += f"\n\n[Decode key usage and certificate constraints](/{lang}/x509-extensions/)."
    if stem == "x509-extensions":
        text += f"\n\n[Apply name constraints and check validity dates](/{lang}/x509-checks/)."
    if stem == "piv-card":
        code = example_code(lang, text)
        calls = {
            "c": ("TC_PIV_catalog_count", "TC_PIV_catalog_get", "TC_PIV_catalog_lookup",
                  "TC_PIV_CCC_read", "TC_PIV_key_history_read", "TC_PIV_bit_group_read"),
            "cpp": ("piv_catalog_count", "piv_catalog_get", "piv_catalog_lookup", "read_ccc",
                    "read_key_history", "read_bit_group"),
            "rust": (".entries", ".get", ".find", "CardCapabilityContainer::read",
                     "KeyHistory::read", "BitGroup::read"),
            "python": ("piv_catalog", ".find", "piv_ccc", "piv_key_history", "piv_bit_group"),
            "dotnet": ("PivCatalog", ".Find", "PivCcc.Read", "PivKeyHistory.Read", "PivBitGroup.Read"),
        }
        metadata = {
            "c": ("TC_PIV_CHUID_read", "TC_PIV_discovery_read", "TC_PIV_discovery_pin_reference", "TC_PIV_printed_read",
                  "TC_PIV_printed_expiration_check"),
            "cpp": ("read_chuid", "read_discovery", "pin_reference", "read_printed", "check_printed_expiration"),
            "rust": ("Chuid::read", "Discovery::read", ".preferred_pin", "PrintedInformation::read", ".check_expiration"),
            "python": ("chuid", "piv_discovery", "piv_printed", "piv_printed_expiration_check"),
            "dotnet": ("Chuid.Read", "PivDiscovery.Read", "PivPrinted.Read", ".CheckExpiration"),
        }
        biometric = {
            "c": ("TC_PIV_CBEFF_read", "TC_PIV_CBEFF_metadata_read", "TC_PIV_CBEFF_format_identify",
                  "TC_PIV_fingerprint_read", "TC_PIV_face_read", "TC_PIV_face_image_read"),
            "cpp": ("read_cbeff", "read_cbeff_metadata", "identify_cbeff_format",
                    "read_fingerprint", "read_face", "read_face_image"),
            "rust": ("Envelope::read", "Metadata::read", ".classify", "FingerprintRecord::read",
                     "FaceRecord::read", ".image"),
            "python": ("piv_cbeff", "piv_cbeff_metadata", "piv_cbeff_format", "piv_fingerprint",
                       "piv_face", ".image"),
            "dotnet": ("PivCbeff.Read", "PivCbeffMetadata.Read", ".IdentifyFormat",
                       "PivFingerprint.Read", "PivFace.Read", ".GetImage"),
        }
        identifiers = {
            "c": ("TC_PIV_oid_identify", "TC_PIV_civ_content_signing_policy", "TC_DER_oid"),
            "cpp": ("piv::identify_oid", "piv::civ_content_signing_policy", "der::read_oid"),
            "rust": (".identify_oid", "civ_content_signing_policy_oid", "der::oid"),
            "python": (".piv_oid_identify", ".piv_civ_content_signing_policy", ".der_oid"),
            "dotnet": ("PivOids.Identify", "PivOids.CivContentSigningPolicy", "Der.ReadOid"),
        }
        certificates = {
            "c": ("TC_PIV_certificate_read", "TC_PIV_certificate_decode"),
            "cpp": ("piv::read_certificate", "piv::decode_certificate"),
            "rust": ("certificate::read", "certificate::decode"),
            "python": (".piv_certificate", ".piv_certificate_decode_into"),
            "dotnet": ("PivCertificate.Read", "PivCertificate.Decode"),
        }
        for call in calls[lang] + metadata[lang] + biometric[lang] + identifiers[lang] + certificates[lang]:
            if call + "(" not in code:
                raise ValueError(f"Missing {call} example in {path}")
    if stem == "piv-sm":
        code = example_code(lang, text)
        for method in ("begin", "finish", "protect", "unprotect"):
            if not re.search(rf"(?:TC_PIV_SM_|\.){method}\(", code, re.I):
                raise ValueError(f"{lang}/{stem} needs a {method} example")
        if lang == "rust":
            sessions = docs[stem].split("## Rust sessions", 1)[1].split("## Objects and storage", 1)[0]
            text += "\n\n## Rust sessions" + sessions
        if lang == "c":
            reference = body(docs[stem])
            build = reference.split("## Rust sessions", 1)[0]
            usage = reference.split("## Objects and storage", 1)[1].split("## C++", 1)[0]
            text += "\n\n" + build + "## Objects and storage" + usage
    if stem == "der":
        check_der(lang, example_code(lang, text))
    if stem == "tlv":
        readers = {
            "c": ("TC_TLV_header_read", "TC_TLV_read", "TC_TLV_read_tree", "TC_TLV_encoded_size", "TC_TLV_encode"),
            "cpp": ("tlv::read_header", "tlv::read", "tlv::read_tree", "tlv::encoded_size", "tlv::encode"),
            "rust": ("Der::read_header", "Der::read", "Der::read_tree", "Iso7816::encoded_len", "Iso7816::encode"),
            "python": (".tlv_header_read", ".tlv_read", ".tlv_read_tree", ".tlv_encoded_size", ".tlv_encode_into"),
            "dotnet": ("Tlv.ReadHeader", "Tlv.Read", "Tlv.ReadTree", "Tlv.GetEncodedSize", "Tlv.Encode"),
        }
        traversal = {
            "c": ("TC_TLV_reader_init", "TC_TLV_reader_child", "TC_TLV_next", "TC_TLV_walk",
                  "TC_TLV_stream_init", "TC_TLV_stream_feed", "TC_TLV_stream_finish"),
            "cpp": (".init", ".init_child", ".next", "tlv::walk", ".feed", ".finish"),
            "rust": ("Der::cursor", ".children", "Der::walk", "Der::stream", ".push", ".finish"),
            "python": (".tlv_reader", ".tlv_children", ".tlv_walk", ".tlv_stream", ".feed", ".finish"),
            "dotnet": ("Tlv.ReadElements", "Tlv.ReadChildren", "Tlv.Walk", "new TlvStream",
                       ".AppendData", ".Finish"),
        }
        code = example_code(lang, text)
        for call in readers[lang] + traversal[lang]:
            if call + "(" not in code:
                raise ValueError(f"Missing {call} example in {path}")
    if stem == "examples" and lang in ("c", "cpp"):
        text = native.FULL_INSTALL + text
        if lang == "c":
            text += "\n\n" + body(docs[stem])
    if lang == "c" and stem == "x509-trust-anchors":
        reference = docs[stem]
        text += "\n\n" + reference[reference.index("## Publish the anchors"):reference.index("## Read anchors in Rust")]
        text += reference[reference.index("## Path controls"):]
    if lang == "c" and stem == "x509-ocsp":
        reference = docs[stem]
        text += "\n\n"
        text += reference[reference.index("## Encode from a certificate"):reference.index("From Rust, select")]
        text += reference[reference.index("Generate the nonce"):]
    if lang == "c" and stem == "x509-crl":
        reference = docs[stem]
        text += "\n\n## Configure the reader\n\n"
        text += reference[reference.index("Include `<tiny_crypto/x509_crl.h>`"):reference.index("Pass the encoded CRL")]
        text += reference[reference.index("The result keeps"):reference.index("For Rust, select")]
        text += "## CRL extensions\n\n" + reference[reference.index("The OID array"):reference.index("Select `x509-crl-extensions`")]
        text += reference[reference.index("## Indexing a collection"):]
    if lang == "c" and stem == "hkdf":
        text += "\n\n" + docs[stem][docs[stem].index("## Inputs and outputs"):]
    if lang == "c" and stem == "der":
        text += "\n\n## Select C readers at build time\n\n" + body(docs[stem]).split("## Read a SHA-256 algorithm identifier", 1)[0] + docs[stem].split("## Readers", 1)[1]
    if lang == "c" and stem in ("gzip", "cms", "drbg", "lds", "piv-card", "twic-ccl", "twic-barcode", "tlv", "scp", "x509-crypto", "x509-store", "ec", "md5", "rsa", "osdp-sc", "credential-validation"):
        text += "\n\n## Native reference\n\n" + body(docs[stem])
    if lang == "cpp":
        text += native.example(LIB, stem)
        if stem in ("x509-crl", "x509-ocsp", "x509-trust-anchors", "cms", "drbg", "piv-card", "credential-validation", "x509-store"):
            heading, contract = cpp_reference(stem)
            text += "\n\n## " + heading + "\n\n" + contract
        if stem == "x509-crypto":
            text += "\n\n## Algorithms and limits\n\n" + docs[stem][docs[stem].index("The provider hashes"):]
    if stem == "aes-kw" and lang != "c":
        start = "Choosing KW or KWP" if lang == "cpp" else "Length limits"
        contract = docs[stem][docs[stem].index("## " + start):]
        if lang == "cpp":
            contract = re.sub(r"TC_AES_(KWP?)_(wrap|unwrap)\b",
                              lambda m: "tiny_crypto::aes_" + m[1].lower() + "_" + m[2], contract)
            contract = contract.replace("*key_data_length", "key_data_length").replace(
                "through\n`key_data_length`", "through the\n`key_data_length` reference")
        else:
            contract = contract.replace("## Length limits", "## Native length limits")
        text += "\n\n" + contract
    task = TASKS.get(stem, "").replace("{lang}", lang)
    if lang == "c" and stem == "an10922":
        task += ("\n\nThe C example below uses a different system identifier, "
                 "`door`. To reproduce the NXP result, use all seven bytes of "
                 "`NXP Abu` instead and size the input array for 17 bytes.")
    return (task + "\n\n" + text).strip()


# Match the runnable code so a paragraph mentioning a mode cannot replace it.
EXAMPLE_TASKS = {
    "x509-trust-anchors": ("key_?id", "unusable|subject", "empty|0x30, 0"),
    "x509-ocsp": ("truncat", "try_?later"),
    "x509-crl": ("truncat", "number"),
    "eac-cvc": (r"check_?encoding\(", r"extension", r"DE00002"),
    "rsa": (r"modulus_?supported\(", r"exponent_?in_?fips_?range\(",
            r"raw_?public\(|apply_raw\(", r"verify_?(rsa_)?v15|V15::verify",
            r"verify_?(rsa_)?pss|Pss256::verify", r"encode_?(rsa_)?v15|V15::encode",
            r"encode_?(rsa_)?pss|Pss256::encode"),
    "x509-checks": tuple(rf"(?:{pattern})\(" for pattern in (
        "name_?s?equal|name::equal", "(?<!general_)(?<!general)name_?within|name::within",
        "general_?name_?within|name::general_within",
        "name_constraints_check|check_name_constraints|name::check_constraints|name_?permitted",
        "certificate_names_check|check_certificate_names|certificate_names_permitted|IsCertificatePermitted",
        "time_compare|CompareTime|\\.cmp", "time_to_unix|to_?unix_?seconds", "valid_?at")),

    "x509-extensions": tuple(
        rf"(?:^|\W)(?:TC_X509_|x509_|read_?)?{name}(?:_read)?\("
        for name in ("basic_?constraints", "key_?usage", "extended_?key_?usage",
                     "authority_?key_?identifier", "subject_?key_?identifier",
                     "name_?constraints", "policy_?constraints")
    ),
    "aes": ("block|ecb", "cbc", "decrypt", "ctr", "ofb", "dynamic",
            r"\b15\b", r"last\b[^\n]*?(?:0x|\\x)ff"),
    "des": ("des", "cbc", "decrypt", "ctr", "ofb", "cfb1", "cfb8", "cfb64", "inverse",
            r"two_?key\b|Tdea2Key"),
    "aead": ("gcm", "ccm", r"eax(?!_?prime)", "eax_?prime", "siv", "tag"),
    "mac": ("hmac", r"sha_?1(?!\d)", "sha_?224", "sha_?256", "sha_?384",
            "sha_?512", "aes.*cmac", "(?:des|tdea).*cmac", "9797", "kmac"),
    "hash": ("sha_?1", "sha_?224", "sha_?256", "sha_?384", "sha_?512", "blake2s", "blake2b"),
    "stream": ("chacha20", "salsa20"),
    "ec": (r"verify_?(digest|prehashed|ecdsa)\(", r"(point_|Try)add(_into)?\(",
           r"(point_|Try)multiply(_into)?\(", r"(ec_|derive_?)public_?key\(",
           r"(validate_|isvalid)public_?key\(", r"(ecdh|agree|TryDeriveRawSecret)\("),
    "hkdf": ("extract", "expand", "derive", "parts", "client to server", "server to client", "42"),
    "kdf": ("sskdf", "kbkdf", "counter", "feedback", "pipeline"),
    "pbkdf2": ("pbkdf2", "19", "20", "33", "sha1", "sha224", "sha256", "sha384", "sha512"),
    "lds": ("hash", "16", "reversed"),
    "drbg": (r"reseed\(", r"generate(?:_into)?\(", r"(?:fill|TC_DRBG_random)\("),
    "cms": ("digest", "signer", "abc"),
}


def der_call(lang, name):
    # The same reader has different spelling in each binding.
    check = name in ("integer_contents", "oid_contents", "null")
    if lang == "c":
        return "TC_DER_" + name
    if lang == "cpp":
        return ("der::check_" if check else "der::read_") + name
    if lang == "python":
        return ".der_" + name
    if lang == "rust":
        if name in ("rsa_public", "rsa_private"):
            name += "_key"
        if name in ("integer_contents", "oid_contents"):
            name = "validate_" + name
        return "der::" + name
    if lang == "dotnet":
        suffix = name.title().replace("_", "").replace("Uint32", "UInt32")
        return ("Der.Validate" if check else "Der.Read") + suffix
    raise ValueError(lang)


def check_der(lang, code):
    inventory = (LIB / "tests/bindings/public-api.txt").read_text()
    readers = re.findall(r"^TC_DER_(\w+) ", inventory, re.M)
    if not readers:
        raise ValueError("Empty DER inventory")
    code = re.sub(r"#.*" if lang == "python" else r"//.*", "", code)
    code = re.sub(r'/\*.*?\*/|"(?:\\.|[^"\\])*"', "", code, flags=re.S)
    for name in readers:
        call = der_call(lang, name)
        if not re.search(re.escape(call) + r"\s*\(", code):
            raise ValueError(f"Missing {call} example in {lang}/der")


def example_code(lang, text):
    syntax = "csharp" if lang == "dotnet" else lang
    blocks = re.findall(rf"^```{syntax}\n(.*?)^```", text, re.M | re.S)
    return "\n".join(blocks).strip()


GUIDE_CALLS = {
    "x509-trust-anchors": {
        "c": ("TC_X509_trust_anchor_list_init", "TC_X509_trust_anchor_next"),
        "cpp": (".init", ".next"),
        "rust": ("TrustAnchors::new", ".next"),
        "python": (".x509_trust_anchors",),
        "dotnet": ("X509.ReadTrustAnchors",),
    },
    "x509-ocsp": {
        "c": ("TC_X509_ocsp_request_write", "TC_X509_ocsp_response_read"),
        "cpp": ("x509::write_ocsp_request", "x509::read_ocsp_response"),
        "rust": (".encoded_size", ".encode", "read_response"),
        "python": (".x509_ocsp_request_write", ".x509_ocsp_response"),
        "dotnet": ("X509.WriteOcspRequest", "X509.ReadOcspResponse"),
    },
    "x509-crl": {
        "c": ("TC_X509_crl_read", "TC_X509_crl_extensions_read"),
        "cpp": ("x509::read_crl", "x509::read_crl_extensions"),
        "rust": ("read_revocation_list", "read_crl_extensions"),
        "python": (".x509_crl", ".x509_crl_extensions"),
        "dotnet": ("X509.ReadCrl", "X509.ReadCrlExtensions"),
    },
    "eac-cvc": {
        "c": ("TC_EAC_CVC_read", "TC_EAC_CVC_public_key_read", "TC_EAC_CVC_extensions_init",
              "TC_EAC_CVC_extension_next"),
        "cpp": ("eac::read", "eac::read_public_key", ".init", ".next"),
        "rust": ("Certificate::read", "PublicKey::read", "Extensions::new", ".next"),
        "python": (".eac_cvc", ".eac_cvc_public_key", ".eac_cvc_extensions"),
        "dotnet": ("EacCvc.Read", "EacCvcPublicKey.Read", "EacCvcExtensions.Read"),
    },
    "lds": {
        "c": ("TC_LDS_read", "TC_LDS_read_content", "TC_LDS_hash_find", "TC_LDS_hash_check"),
        "cpp": ("lds::read", "lds::read_content", "lds::find_hash", "lds::check_hash"),
        "rust": ("SecurityObject::read_der", "SecurityObject::read_content", ".group_hash", ".check_group",
                 "lds::find_group_hash", "lds::check_group_hash"),
        "python": (".lds_read", ".lds_hash", ".lds_hash_check"),
        "dotnet": ("LdsSecurityObject.Read", "LdsSecurityObject.ReadContent", ".FindHash", ".CheckHash"),
    },
    "cms": {
        "c": tuple("TC_CMS_" + op for op in (
            "signed_data_read", "signers_init", "signer_next", "signer_info_read", "digest_algorithms_check",
            "signed_attributes_read", "content_digest", "content_digest_check")),
        "cpp": (".read_signed_data", ".init_signers", ".next_signer", ".read_signer_info",
                ".check_digest_algorithm", ".read_signed_attributes", ".content_digest", "cms::check_content_digest"),
        "rust": ("cms::read_signed_data_der", "Signers::new", ".next", "cms::read_signer_info",
                 ".check_digest_algorithm", "cms::read_signed_attributes", "cms::content_digest", ".check_content_digest"),
        "python": (".cms_signed_data", ".cms_signers", ".cms_signer_info", ".cms_digest_algorithms_check",
                   ".cms_signed_attributes", ".cms_content_digest", ".cms_content_digest_check"),
        "dotnet": ("CmsSignedData.Read", "CmsSigners.Read", "CmsSignerInfo.Read", ".CheckDigestAlgorithm",
                   "CmsSignedAttributes.Read", "CmsContent.ComputeDigest", ".CheckContentDigest"),
    },
    "drbg": {
        "c": ("TC_DRBG_random", "TC_DRBG_random_source"),
        "cpp": (".fill", ".random_source"),
        "rust": ("rng.fill", "draw_sample"),
        "python": ("rng.fill", "random_bytes"),
        "dotnet": ("rng.Fill", "source"),
    },
}


@lru_cache(maxsize=None)
def supported(lang, stem):
    if stem in tutorials or stem in TUTORIAL_SECTIONS:
        path = Path(f"guides/{lang}/{stem}.md")
        code = example_code(lang, path.read_text())
        if not code:
            raise ValueError(f"Missing {lang} program in {path}")
        if stem in GUIDE_CALLS:
            for method in GUIDE_CALLS[stem][lang]:
                if not re.search(re.escape(method) + r"\s*\(", code):
                    raise ValueError(f"Missing {method} in {path}")
        if stem == "ec" and lang in ("c", "cpp"):
            query = "TC_EC_coordinate_bytes" if lang == "c" else "tiny_crypto::ec_coordinate_bytes"
            if query + "(" not in code:
                raise ValueError(f"Missing {query} in {path}")
        if stem == "rsa":
            # Each guide must verify both schemes with a single prepared key.
            prepared = {
                "c": ("TC_RSA_workspace_words", "TC_RSA_prepare_public_key", "TC_RSA_verify_v15_prepared",
                      "TC_RSA_verify_pss_prepared", "TC_RSA_prepared_public_key_clear"),
                "cpp": ("tc::rsa_workspace_words", "tc::rsa_prepare_public_key", "tc::rsa_verify_v15_prepared",
                        "tc::rsa_verify_pss_prepared", "tc::rsa_prepared_public_key_clear"),
                "rust": ("PreparedPublicKey::prepare", "V15::verify_prepared",
                         "Pss256::verify_prepared"),
                "python": ("crypto.prepare_rsa_public_key", "prepared.verify_v15",
                           "prepared.verify_pss"),
                "dotnet": ("Rsa.PreparePublicKey", "key.VerifyV15Digest", "key.VerifyPssDigest"),
            }
            for method in prepared[lang]:
                if method + "(" not in code:
                    raise ValueError(f"Missing prepared RSA call {method} in {path}")
        if stem == "kdf":
            fragments = {
                "c": r"TC_SSKDF_SHA256\([^,]+,[^,]+,\s*3\s*,",
                "cpp": r"sskdf_sha256\([^,]+,[^,]+,\s*3\s*,",
                "rust": r"::derive_parts_into\(",
                "python": r"\.sskdf_parts_into\(",
                "dotnet": r"Sskdf\.DeriveParts\(",
            }
            if not re.search(fragments[lang], code):
                raise ValueError(f"Missing multipart FixedInfo example in {path}")
        if stem in STREAM_CALLS and not STREAM_CALLS[stem].search(code):
            raise ValueError(f"Missing streaming {stem} example in {path}")
        for pattern in EXAMPLE_TASKS[stem]:
            if not re.search(pattern, code, re.I):
                raise ValueError(f"Missing {pattern} example in {path}")
        return True
    return lang in ("c", "cpp") or Path(f"guides/{lang}/{stem}.md").is_file()


def chapter(lang, slug, label, stems):
    available = [stem for stem in stems if supported(lang, stem)]
    missing.extend(f"{lang}/{slug}: {stem}" for stem in stems if stem not in available)
    if stems and not available:
        return None
    route = f"{lang}/{slug}"
    links = [f"[{LANG[lang]} guides](/{lang}/)"]
    links += [f"[{name}](/{other}/{slug}/)" for other, name in LANG.items()
              if other != lang and (not stems or any(supported(other, s) for s in stems))]
    if slug == "scp" and lang in ("cpp", "dotnet"):
        label = "GlobalPlatform SCP03"
    sections = [f"# {label} in {LANG[lang]}", DESCRIPTIONS[route]]
    if not stems or slug == "twic":
        sections.append(material(lang, slug))
    for stem in available:
        content = material(lang, stem)
        if stem in ("twic-ccl", "x509-store"):
            code = example_code(lang, content)
            for method in ("prepare", "publish", "acquire"):
                if not re.search(rf"{method}\(", code, re.I):
                    raise ValueError(f"{lang}/{stem} needs a {method} example")
        if stem != slug:
            heading = docs[stem].split("\n# ", 1)[1].splitlines()[0]
            content = re.sub(r"^##(?=#* )", "###", content, flags=re.M)
            sections.append(f'<span id="{stem}"></span>\n\n## {heading}')
        sections.append(content)
    if route == "cpp/scp":
        sections.append("For cards using Triple DES, see [SCP01 and SCP02 in C++](/cpp-scp-tdea/).")
    exercise, advice, next_topic = PRACTICE[slug]
    next_label = next(group[next_topic][0] for group in CHAPTERS.values() if next_topic in group)
    sections.append(f"## {exercise}\n\n{advice}\n\n"
                    f"Related guide: [{next_label} in {LANG[lang]}](/{lang}/{next_topic}/).")
    text = "\n\n".join(sections)
    if stems and not example_code(lang, text):
        raise ValueError(f"{route} needs an example in {LANG[lang]}")
    write(route, text, f"docs/{slug}.md", lang, " · ".join(links))
    return dict(slug=route, label=label)


def group(label, items, collapsed=True):
    return dict(label=label, items=list(items), collapsed=collapsed)


def guide_directory():
    sections = ["## Find a guide by task",
                "Choose a language beside the topic to open its examples."]
    for category, chapters in CHAPTERS.items():
        sections.append(f"### {category}")
        rows = []
        for slug, (label, _) in chapters.items():
            links = " · ".join(f"[{name}](/{lang}/{slug}/)" for lang, name in LANG.items())
            rows.append(f"- {label} ({links})")
        sections.append("\n".join(rows))
    return "\n\n".join(sections)


native.check_example_builds()
for page in OUT.rglob("*.md"):
    page.unlink()
if set(PRACTICE) != {slug for group in CHAPTERS.values() for slug in group}:
    raise ValueError("Every task needs a practical exercise")
for article in ARTICLES:
    text = Path(f"articles/{article}.md").read_text()
    for line in text.splitlines():
        if "[C](" in line:
            for code, name in LANG.items():
                if f"[{name}](/{code}/" not in line:
                    raise ValueError(f"{article} needs a {name} link in {line}")
    write(article, text)
hubs = " · ".join(f"[{titles[key]}](/{key}/)" for key in ARTICLES)
sidebar = [group("Tiny-Crypto", ["guide", *LANG], False), group("By application and standard", ARTICLES, False)]
for lang, name in LANG.items():
    categories = []
    index = [PACKAGES[lang], hubs, "## Operation guides"]
    for category, chapters in CHAPTERS.items():
        items = [chapter(lang, slug, *entry) for slug, entry in chapters.items()]
        items = [item for item in items if item]
        if items:
            categories.append(group(category, items, False))
            index.append(f"### {category}")
            index.append(" · ".join(f"[{i['label']}](/{i['slug']}/)" for i in items))
    sidebar.append(group(name, categories))
    file = next(file for file, slug in routes.items() if slug == lang)
    text = (LIB / file).read_text()
    _, rest = text.split("\n# ", 1)
    heading, content = rest.split("\n", 1)
    intro, rest = content.strip().split("\n\n", 1)
    if lang == "python":
        rest = rest.replace("python -m pip install ./bindings/python",
                            "# For a source install instead of the PyPI wheel:\n# python -m pip install ./bindings/python")
    write(lang, f"# {heading}\n\n{intro}\n\n" + "\n\n".join(index) + "\n\n" + rest, file, lang)
for file, slug in routes.items():
    if slug not in OPS and slug not in LANG:
        text = (LIB / file).read_text()
        if slug == "index":
            before, marker, after = text.partition("## Features")
            if not marker:
                raise ValueError("Missing location for the guide directory")
            text = before + hubs + "\n\n" + guide_directory() + "\n\n" + marker + after
        write(slug, text, file)
sidebar.append(group("Build and reference", sorted(k for k in titles
                                                   if "/" not in k and k not in LANG and k not in ARTICLES and k not in ("guide", "index"))))
upcoming = {topic.replace(".", "-") for topic in UPCOMING_TOPICS - docs.keys()}
if set(titles) != (set(SHARED) | set(DESCRIPTIONS)) - upcoming:
    raise ValueError("Metadata and published routes differ")
if missing:
    raise ValueError(f"Missing language material: {missing}")
native.link_examples(OUT / "c", LIB)
Path("routes.json").write_text(json.dumps(sorted(map(route_path, titles)), indent=2) + "\n")
Path("navigation.json").write_text(json.dumps(sidebar, indent=2))
print(f"{len(titles)} pages from {REV}")
