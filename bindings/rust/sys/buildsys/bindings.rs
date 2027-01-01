// SPDX-License-Identifier: GPL-2.0-or-later
//! Raw declarations generated from the installed headers.

use crate::tuning::NativeTuning;
use std::collections::BTreeSet;
use std::path::Path;

/// Public macros that the wrapper also declares as a typed constant. Bindgen
/// would take the type of the macro from its value, and whether it can evaluate
/// a macro such as `UINT16_C(1)` depends on the platform's `stdint.h`.
#[derive(Debug)]
struct TypedConstants(BTreeSet<String>);

impl TypedConstants {
    fn new(wrapper: &str) -> Self {
        Self(
            wrapper
                .split_whitespace()
                .filter_map(|word| word.strip_prefix("TC_RUST_CONST_"))
                .map(|name| format!("TC_{name}"))
                .collect(),
        )
    }
}

impl bindgen::callbacks::ParseCallbacks for TypedConstants {
    fn will_parse_macro(&self, name: &str) -> bindgen::callbacks::MacroParsingBehavior {
        if self.0.contains(name) {
            bindgen::callbacks::MacroParsingBehavior::Ignore
        } else {
            bindgen::callbacks::MacroParsingBehavior::Default
        }
    }
}

/// The header both bindgen and the layout check read.
pub fn wrapper(rsa_widths: &[u16]) -> String {
    let entries = rsa_widths
        .iter()
        .map(|width| format!("entry(operation, {width})"))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "#define TC_RUST_RSA_WIDTHS(entry,operation) {entries}\n{}",
        include_str!("wrapper.h")
    )
}

pub fn generate(
    wrapper: &str,
    include: &Path,
    out: &Path,
    target_flags: &[&str],
    bare_metal: bool,
    tuning: NativeTuning,
) -> bindgen::Bindings {
    // The macro fallback reads headers from files.
    let header = out.join("tiny_crypto_rust.h");
    std::fs::write(&header, wrapper).expect("cannot write the binding header");
    bindgen::Builder::default()
        .parse_callbacks(Box::new(tuning))
        .parse_callbacks(Box::new(TypedConstants::new(wrapper)))
        // cexpr cannot evaluate casts or function-like macros.
        .clang_macro_fallback()
        .clang_macro_fallback_build_dir(out)
        .header(header.to_str().expect("OUT_DIR is not UTF-8"))
        .clang_arg(format!("-I{}", include.display()))
        .clang_arg("-Isrc")
        .clang_args(target_flags.iter().copied())
        // For bare-metal targets, use libclang's own freestanding headers.
        // Another clang executable can introduce a conflicting stdint.h wrapper.
        .clang_args(bare_metal.then_some("-ffreestanding"))
        .detect_include_paths(!bare_metal)
        .use_core()
        .derive_copy(false)
        .derive_debug(false)
        // Every public constant and type. Function names stay explicit so the
        // binding inventory can review each operation.
        .allowlist_type("(TC|tc)_.*")
        .allowlist_var("TC_.*")
        .allowlist_function("tc_aes_(gcm|ccm|eax)_tag_class")
        .allowlist_function("TC_PBKDF2_HMAC_SHA[0-9]+_derive_bounded")
        .allowlist_function("TC_BLAKE2[BS]_(init|update|final|ctx_clear)")
        .allowlist_function("TC_Blowfish_(init|clear|encrypt|decrypt|CBC_decrypt)")
        .allowlist_function("TC_LRP_(init|clear|eval|LRICB_crypt|CMAC)")
        .allowlist_function("TC_(ChaCha20|Salsa20)_(init|xor|ctx_clear)")
        .allowlist_function("TC_(secure_zero|ct_equal|CRC(16|32)_update|(MD5|SHA[0-9]+)_(init|update|final|ctx_clear|digest)|AES_((ECB|dynamic)_(encrypt|decrypt)|key_init|key_ctx_clear|dynamic_key_(init|clear))|RSA_(workspace_words|keygen_(init|step|clear|step_work))|DES_ISO9797_(init|update|final|ctx_clear|(MAC|verify)(_short_tag)?)|AN10922_diversify|KBKDF_(fixed_input|(HMAC_SHA[0-9]+|(AES|DES)_CMAC)_(counter|feedback|pipeline))|SSKDF_SHA[0-9]+|HKDF_SHA[0-9]+_(extract|expand|derive)|KMAC256_(init|update|ctx_clear|(digest|final|verify)(_short_tag)?)|HMAC_SHA[0-9]+_(init|update|final|ctx_clear|digest(_short_tag)?|verify(_short_tag)?)|(AES|DES)_CMAC(_(verify(_short_tag)?|short_tag|init|set_iv|update|final|ctx_clear))?|AES_(CCM|EAX(_PRIME)?)_(encrypt|decrypt)(_short_tag)?|AES_SIV_(encrypt|decrypt)|AES_KWP?_(wrap|unwrap)|AES_GCM_(encrypt(_short_tag|_update|_finish)?|decrypt(_short_tag)?|init(_short_tag)?|aad_update|ctx_clear)|ECDH|ECDSA_verify_digest|ECDSA_sign_digest(_external_random)?|EC_(operation_work|point_add|point_multiply|public_key|validate_public_key|generate_key_pair))")
        .allowlist_function("TC_AES_(init_sbox|init|ctx_clear|set_iv|CBC_(encrypt|decrypt)|(CTR|OFB)_crypt)")
        .allowlist_function("TC_DES_(init|ctx_clear|set_iv|(ECB|CFB1|CFB8|CFB64)_(encrypt|decrypt)|CBC_(encrypt|decrypt)(_inverse)?|(CTR|OFB)_crypt)")
        .allowlist_function("TC_AES_dynamic_(CBC_(encrypt|decrypt)|CMAC_(init|update|final|clear|verify))")
        .allowlist_function("TC_RSA_(raw_public|public_work|raw_private|private_work|validation_work|validate_(private_key|crt)|derive_crt|encode_(v15|pss)_(digest|work)|verify_(v15|pss)_(digest|prepared)|verify_(v15|pss)_(work|prepared_work)|sign_(v15|pss)_(digest|work)|prepare_public_key|prepared_public_(key_clear|work))")
        .allowlist_function("TC_(EC_coordinate_bytes|RSA_(modulus_supported|exponent_in_fips_range))")
        .allowlist_function("TC_RSA_((encrypt|decrypt)_oaep(_work)?|oaep_work)")
        .allowlist_function("TC_GZIP_decode")
        .allowlist_function("TC_CMS_(signed_data_read|signer_info_read|signers_init|signer_next|signed_attributes_read|signer_verify_(content|digest))|tc_cms_signer_info_read_checked")
        .allowlist_function("TC_CMS_(content_digest(_check)?|digest_algorithms_check)")
        .allowlist_function("TC_CMS_(signer|signed_data)_path_build")
        .allowlist_function("tc_piv_security_(group_find|mapping_at)")
        .allowlist_function("TC_PIV_CMS_(read|identifiers_match)")
        .allowlist_function("TC_X509_crl_(read|extensions_read|verify_prepared|index_init)")
        .allowlist_function("TC_X509_crl_prepare_(memory|begin|step|finish|clear|size|alignment)")
        .opaque_type("TC_X509_crl_storage")
        .allowlist_function("TC_X509_ocsp_(response_read|request_write|response_verify|request_encode)")
        .allowlist_function("TC_TLV_(header_read|read|reader_(init|child)|next|read_tree|walk|stream_(init|feed|finish)|encode|encoded_size)")
        .allowlist_function("TC_DER_.*|TC_KEY_rsa_private_(read|signature_check)|tc_pki_rsa_private_read")
        .allowlist_function("TC_LDS_(read|read_content|hash_find|hash_check)|tc_lds_read")
        .allowlist_function("tc_(lds_read_content_profile|piv_security_hash_check)")
        .allowlist_function("TC_(AAMVA_(field|subfile)_find|FASCN_(read|write)|TWIC_(uuid_(read|write|match)|tpk_read|object_(encrypt|decrypt)))")
        .allowlist_function("TC_X509_signature_verify(_message|_digest)?|TC_X509_native_provider|tc_x509_read")
        .allowlist_function("TC_X509_(trust_anchor_(list_init|next)|store_anchor_from_certificate)")
        .allowlist_function("TC_X509_path_(build|validate(_with_anchor)?|workspace_(alignment|size|init))")
        .allowlist_function("TC_X509_(certificate_names_check|issuer_check)")
        .allowlist_function("TC_X509_path_check_revocation")
        .allowlist_function("tc_x509_path_(build_work|revocation_coverage)")
        .allowlist_function("TC_X509_store_(array_source|prepare|discard|publish|acquire|release)|tc_x509_store_array_source")
        .opaque_type("TC_X509_path_storage")
        .allowlist_function("TC_validation_(capacity_init|context_init|options_set_compatibility|workspace_(alignment|size|init))")
        .allowlist_function("TC_(CMS|X509)_validate")
        .opaque_type("TC_validation_storage")
        .allowlist_function("TC_X509_(name_(init|equal|within|constraints_check)|rdn_(next|attributes_init)|attribute_next|general_name(_next|_within)|general_names(_contents)?_init|general_subtrees_init|general_subtree_next)")
        .allowlist_function("TC_X509_((subject|authority)_key_identifier_read|extensions_init|extension_next|name_constraints_read|policy_(mappings_init|mapping_next|next|qualifiers_init|qualifier_next|constraints_read)|policies_init|((extended_)?key_usage|basic_constraints)_read)")
        .opaque_type("TC_TLV_(stream|frame)")
        .allowlist_function("TC_OSDP_SC_.*")
        .allowlist_function("TC_APDU_(command_(size|encode)|proprietary_command_(size|encode)|response_read|status_classify|channel_(init(_manual)?|clear|restrict|exchanges_left)|exchange_(begin|resume|abort)|transceive(_proprietary)?)")
        .allowlist_function("TC_PIV_(application_read|select|get_data|verify_status|pin_verify|status_classify|link_(init|clear|info_get|status))|tc_piv_((select|get_data|verify)_(begin|finish)|pin_(check|retry_check|pad)|link_info_get|link_status)")
        .allowlist_function("TC_PIV_key_prove|TC_TWIC_nexgen_key_prove|tc_piv_key_proof_(begin|finish)|tc_twic_nexgen_key_proof_begin")
        .allowlist_function("TC_PIV_key_parameters_select")
        .allowlist_function("TC_PIV_certificate_identity_read")
        .allowlist_function("TC_(PIV|TWIC)_(authentication_identifiers_read|card_identifiers_(read|match))")
        .allowlist_function("TC_PIV_(oid_identify|civ_content_signing_policy)")
        .allowlist_function("tc_piv_digest(_oid)?_allowed")
        .allowlist_function("tc_piv_catalog_(access_met|digest_target)")
        .allowlist_function("tc_piv_cvc_signer_policy")
        .allowlist_function("tc_piv_chuid_binding|tc_piv_apply_content_signer_policy")
        .allowlist_function("tc_piv_(chuid_profile_allowed|profile_attribute_oids|biometric_contents_check)")
        .allowlist_function("tc_piv_apply_distinct_biometric_signer_policy")
        .allowlist_function("TC_PIV_(CCC|CHUID|key_history|bit_group|pairing_code)_read")
        .allowlist_function("TC_PIV_discovery_(read|get|pin_reference)|TC_PIV_vci_establish|tc_piv_(discovery_(begin|finish)|vci_prepare|pairing_(begin|finish))")
        .allowlist_function("TC_PIV_catalog_(count|get|lookup)")
        .allowlist_function("TC_PIV_inventory_(read|find|clear)|tc_piv_inventory_(init|begin|finish)")
        .allowlist_function("TC_PIV_card_(check|prove_keys|crl_targets|chuid_profile)")
        // Keep C unions and avoid generating unsafe field accessors.
        .default_non_copy_union_style(bindgen::NonCopyUnionStyle::ManuallyDrop)
        .allowlist_function("TC_PIV_card_certificate_validate(_with_ocsp)?")
        .allowlist_function("TC_PIV_card_report_(find|accepts)")
        .allowlist_function("TC_PIV_SM_(begin|clear|get_state|finish|authenticate_response|peer_matches|ciphertext_size|protect|unprotect)")
        .allowlist_function("TC_PIV_(SM_key_request|link_(secure|unsecure|sm_peer_matches))|tc_piv_sm_key_request_(begin|finish)")
        .allowlist_function("tc_piv_link_unsecure_scoped")
        .opaque_type("TC_PIV_SM((_authentication)?_workspace)?")
        .blocklist_type("TC_PIV_SM((_authentication)?_workspace)?__bindgen_ty_.*")
        .allowlist_function("TC_SCP(01|02|03|11)_.*")
        .allowlist_function("TC_CMS_credential_validate")
        .allowlist_function("TC_PIV_(CHUID|biometric|content_signer|CVC)_validate")
        .allowlist_function("TC_TWIC_unsigned_CHUID_validate")
        .allowlist_function("TC_PIV_security_(group_find|authenticate|digest_check|validate)")
        .allowlist_function("TC_PIV_(security_read|CBEFF_(read|metadata_read|format_identify))")
        .allowlist_function("TC_PIV_(printed|fingerprint|face|face_image)_read")
        .allowlist_function("TC_PIV_printed_expiration_check")
        .allowlist_function("TC_PIV_CVC_(read|chain_verify)")
        .allowlist_function("TC_EAC_CVC_(read|public_key_read|extensions_init|extension_next|check_encoding)")
        .allowlist_function("TC_key_challenge_(prepare|verify|clear)")
        .allowlist_function("TC_PIV_certificate_(read|decode)")
        .allowlist_function("TC_TWIC_CCL_.*|tc_twic_ccl_index_from_memory")
        .allowlist_function("TC_X509_(time_(to_unix|compare|check)|valid_at|subject_public_key|read)|tc_x509_time_(check|window)")
        .opaque_type("TC_PIV_link")
        .opaque_type("TC_APDU_channel|TC_APDU_exchange")
        .opaque_type("TC_GZIP_workspace")
        // Caller-owned verification scratch. The hash union inside has no Rust form.
        .opaque_type("TC_EdDSA_workspace")
        .blocklist_type("TC_EdDSA_hash")
        // The native state is private. Suppress nested union declarations that
        // bindgen would otherwise emit alongside the opaque storage.
        .opaque_type("TC_DRBG")
        .blocklist_type("TC_DRBG__bindgen_ty_.*")
        .allowlist_function("TC_DRBG_(instantiate|reseed|generate|uninstantiate|random|random_source)")
        .allowlist_function("tc_des_binding_(key_init|(encrypt|decrypt)_block|cbc_(encrypt|decrypt)(_inverse)?|(ctr|ofb)_apply|cfb(1|8|64)_(encrypt|decrypt))")
        .allowlist_function("tc_aes_iv_(cbc_(encrypt|decrypt)|(ctr|ofb)_apply)")
        .allowlist_function("tc_aes_binding_(key_init|(encrypt|decrypt)_block)")
        .generate()
        .expect("could not generate tiny-crypto bindings")
}

// The tc_ prefix marks engines that the safe crate shares with the C library.
// They stay reachable for that crate and out of the documented raw API.
pub fn hide_private_items(bindings: &str) -> String {
    let mut hidden = String::with_capacity(bindings.len());
    for line in bindings.lines() {
        let item = line.trim_start();
        if item.starts_with("pub fn tc_") || item.starts_with("pub struct tc_") {
            hidden.push_str("#[doc(hidden)]\n");
        }
        hidden.push_str(line);
        hidden.push('\n');
    }
    hidden
}
