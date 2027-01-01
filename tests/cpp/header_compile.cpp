/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */

#include <tiny_crypto/tiny_crypto.hpp>
#if TC_ENABLE_MD5
#include <tiny_crypto/hash.hpp>
#endif

template <typename Left, typename Right> struct same_type {
  enum { value = 0 };
};
template <typename Type> struct same_type<Type, Type> {
  enum { value = 1 };
};
static_assert(same_type<TC_result, TC_status>::value, "TC_status must be the shared result");
static_assert(same_type<TC_result, TC_EC_result>::value, "EC must use the shared result");
static_assert(same_type<TC_result, TC_RSA_result>::value, "RSA must use the shared result");
static_assert(same_type<TC_result, TC_TLV_result>::value, "TLV must use the shared result");
static_assert(same_type<tiny_crypto::result, tiny_crypto::status>::value,
              "C++ result aliases must be identical");
static_assert(TC_TLV_INVALID < TC_TLV_OK && TC_TLV_END > TC_TLV_OK,
              "TLV error and flow-control signs are public parser behavior");
static_assert(TC_DRBG_ENTROPY != TC_DRBG_ERROR, "entropy failure must remain distinguishable");
static_assert(TC_CREDENTIAL_REVOKED != TC_CREDENTIAL_INVALID,
              "revocation must remain distinguishable from invalid input");
static_assert(TC_PIV_CARD_STATUS != TC_PIV_REFUSED,
              "card status must remain distinguishable from a local refusal");
#if TC_ENABLE_X509
#include <tiny_crypto/key_challenge.h>
#include <tiny_crypto/x509_path.h>
#include <tiny_crypto/x509_crl.h>
#include <tiny_crypto/x509_revocation.h>
#include <tiny_crypto/x509_store.h>
#include <tiny_crypto/rsa.h>
#include <tiny_crypto/rsa.hpp>
#endif

/* Explicit instantiation compiles every member of the hash and HMAC
 * templates, including members a test does not call. */
#if TC_ENABLE_MD5
template class tiny_crypto::basic_hash<tiny_crypto::detail::tc_md5_traits>;
#endif
#if TC_ENABLE_SHA1
template class tiny_crypto::basic_hash<tiny_crypto::detail::tc_sha1_traits>;
#endif
#if TC_ENABLE_SHA224
template class tiny_crypto::basic_hash<tiny_crypto::detail::tc_sha224_traits>;
#endif
#if TC_ENABLE_SHA256
template class tiny_crypto::basic_hash<tiny_crypto::detail::tc_sha256_traits>;
#endif
#if TC_ENABLE_SHA384
template class tiny_crypto::basic_hash<tiny_crypto::detail::tc_sha384_traits>;
#endif
#if TC_ENABLE_SHA512
template class tiny_crypto::basic_hash<tiny_crypto::detail::tc_sha512_traits>;
#endif
#if TC_ENABLE_HMAC && TC_ENABLE_SHA1
template class tiny_crypto::basic_hmac<tiny_crypto::detail::tc_hmac_sha1_traits>;
#endif
#if TC_ENABLE_HMAC && TC_ENABLE_SHA224
template class tiny_crypto::basic_hmac<tiny_crypto::detail::tc_hmac_sha224_traits>;
#endif
#if TC_ENABLE_HMAC && TC_ENABLE_SHA256
template class tiny_crypto::basic_hmac<tiny_crypto::detail::tc_hmac_sha256_traits>;
#endif
#if TC_ENABLE_HMAC && TC_ENABLE_SHA384
template class tiny_crypto::basic_hmac<tiny_crypto::detail::tc_hmac_sha384_traits>;
#endif
#if TC_ENABLE_HMAC && TC_ENABLE_SHA512
template class tiny_crypto::basic_hmac<tiny_crypto::detail::tc_hmac_sha512_traits>;
#endif

/* Array-deduced function templates that the function below does not call. */
#if TC_ENABLE_SHA256
template TC_status tiny_crypto::SHA256::digest<16>(const uint8_t (&)[16],
                                                   uint8_t (&)[TC_SHA256_DIGESTLEN]) noexcept;
#if TC_ENABLE_HMAC
template TC_status tiny_crypto::HMAC_SHA256::init<16>(const uint8_t (&)[16]) noexcept;
#endif
#endif
#if TC_ENABLE_AES && TC_AES_ENABLE_CBC
template TC_status tiny_crypto::AES::decrypt_cbc<16>(uint8_t (&)[16]) noexcept;
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CFB1
template TC_status tiny_crypto::DES::decrypt_cfb1<8>(uint8_t (&)[8], size_t) noexcept;
#endif
#if TC_ENABLE_RSA
template tiny_crypto::rsa_result
tiny_crypto::rsa_raw_private<128>(const tiny_crypto::rsa_public_key&, tiny_crypto::bytes,
                                  tiny_crypto::bytes, const tiny_crypto::rsa_workspace&,
                                  uint8_t (&)[128], tiny_crypto::rsa_execution&) noexcept;
template tiny_crypto::rsa_result
tiny_crypto::rsa_encode_v15_digest<128>(const tiny_crypto::rsa_v15_options&, tiny_crypto::bytes,
                                        uint8_t (&)[128], TC_work_budget&) noexcept;
template tiny_crypto::rsa_result
tiny_crypto::rsa_encode_pss_digest<128>(const tiny_crypto::rsa_pss_options&, tiny_crypto::bytes,
                                        tiny_crypto::bytes, uint8_t (&)[128],
                                        TC_work_budget&) noexcept;
#endif
#if TC_ENABLE_EC
template tiny_crypto::ec_result tiny_crypto::ec_public_key<65>(tiny_crypto::ec_curve,
                                                               tiny_crypto::bytes, uint8_t (&)[65],
                                                               tiny_crypto::ec_workspace&,
                                                               TC_work_budget&) noexcept;
template tiny_crypto::ec_result
tiny_crypto::ec_generate_key_pair<32, 65>(tiny_crypto::ec_curve, uint8_t (&)[32], uint8_t (&)[65],
                                          tiny_crypto::ec_workspace&,
                                          tiny_crypto::ec_execution&) noexcept;
template tiny_crypto::ec_result tiny_crypto::ecdh<32>(tiny_crypto::ec_curve, tiny_crypto::bytes,
                                                      tiny_crypto::bytes, uint8_t (&)[32],
                                                      tiny_crypto::ec_workspace&,
                                                      TC_work_budget&) noexcept;
template tiny_crypto::ec_result tiny_crypto::ecdsa_sign_digest<64>(
    tiny_crypto::ec_curve, tiny_crypto::bytes, tiny_crypto::bytes, tiny_crypto::bytes,
    uint8_t (&)[64], tiny_crypto::ecdsa_workspace&, const tiny_crypto::ecdsa_sign_options&,
    TC_work_budget&) noexcept;
template tiny_crypto::ec_result tiny_crypto::ecdsa_sign_digest_external_random<64>(
    tiny_crypto::ec_curve, tiny_crypto::bytes, tiny_crypto::bytes, tiny_crypto::bytes,
    uint8_t (&)[64], tiny_crypto::ecdsa_workspace&, tiny_crypto::ec_execution&) noexcept;
#endif

/* Profiles that reduce a hash or HMAC typedef use these shapes. */
#if TC_ENABLE_SHA256
template class tiny_crypto::detail::tc_hash_stream_only<tiny_crypto::detail::tc_sha256_traits>;
template class tiny_crypto::detail::tc_hash_oneshot_only<tiny_crypto::detail::tc_sha256_traits>;
#if TC_ENABLE_HMAC
template struct tiny_crypto::detail::tc_hmac_oneshot<tiny_crypto::detail::tc_hmac_sha256_mac,
                                                     tiny_crypto::detail::tc_hmac_sha256_verifier>;
#endif
#endif

/* The session and snapshot classes inherit their members from templates.
 * Explicit instantiation compiles every one of them. */
#if TC_SCP_ENABLE_01
template class tiny_crypto::detail::TDEASessionKeys<tiny_crypto::detail::SCP01>;
#if TC_SCP01_ENABLE_HOST
template class tiny_crypto::detail::TDEASession<tiny_crypto::detail::SCP01, TC_SCP_ROLE_HOST>;
template class tiny_crypto::detail::TDEAHost<tiny_crypto::detail::SCP01>;
#endif
#if TC_SCP01_ENABLE_CARD
template class tiny_crypto::detail::TDEASession<tiny_crypto::detail::SCP01, TC_SCP_ROLE_CARD>;
template class tiny_crypto::detail::TDEACard<tiny_crypto::detail::SCP01>;
#endif
#endif
#if TC_SCP_ENABLE_02
template class tiny_crypto::detail::TDEASessionKeys<tiny_crypto::detail::SCP02>;
#if TC_SCP02_ENABLE_HOST
template class tiny_crypto::detail::TDEASession<tiny_crypto::detail::SCP02, TC_SCP_ROLE_HOST>;
template class tiny_crypto::detail::TDEAHost<tiny_crypto::detail::SCP02>;
#endif
#if TC_SCP02_ENABLE_CARD
template class tiny_crypto::detail::TDEASession<tiny_crypto::detail::SCP02, TC_SCP_ROLE_CARD>;
template class tiny_crypto::detail::TDEACard<tiny_crypto::detail::SCP02>;
#endif
#endif
#if TC_SCP_ENABLE_03
template class tiny_crypto::detail::SCPSessionStorage<tiny_crypto::detail::SCP03>;
#if TC_SCP03_ENABLE_HOST
template class tiny_crypto::detail::SCPHostMessaging<tiny_crypto::detail::SCP03>;
#endif
#if TC_SCP03_ENABLE_CARD
template class tiny_crypto::detail::SCPCardMessaging<tiny_crypto::detail::SCP03>;
#endif
#endif
#if TC_SCP_ENABLE_11
template class tiny_crypto::detail::SCPSessionStorage<tiny_crypto::detail::SCP11>;
#if TC_SCP11_ENABLE_HOST
template class tiny_crypto::detail::SCPHostMessaging<tiny_crypto::detail::SCP11>;
#endif
#if TC_SCP11_ENABLE_CARD
template class tiny_crypto::detail::SCPCardMessaging<tiny_crypto::detail::SCP11>;
#endif
#endif
#if TC_X509_NEEDS_STORE_SNAPSHOT
template class tiny_crypto::detail::SnapshotSlot<tiny_crypto::x509::detail::X509Snapshots>;
template class tiny_crypto::detail::SnapshotReader<tiny_crypto::x509::detail::X509Snapshots>;
template class tiny_crypto::detail::SnapshotStore<tiny_crypto::x509::detail::X509Snapshots>;
#endif
#if TC_CCL_SELECTED(SNAPSHOT)
template class tiny_crypto::detail::SnapshotSlot<tiny_crypto::detail::CCLSnapshots>;
template class tiny_crypto::detail::SnapshotReader<tiny_crypto::detail::CCLSnapshots>;
template class tiny_crypto::detail::SnapshotStore<tiny_crypto::detail::CCLSnapshots>;
#endif
#if TC_ENABLE_BLAKE2
template class tiny_crypto::detail::blake2_stream<
    TC_BLAKE2B_ctx, TC_BLAKE2B_init, TC_BLAKE2B_update, TC_BLAKE2B_final, TC_BLAKE2B_ctx_clear>;
template class tiny_crypto::detail::blake2_stream<
    TC_BLAKE2S_ctx, TC_BLAKE2S_init, TC_BLAKE2S_update, TC_BLAKE2S_final, TC_BLAKE2S_ctx_clear>;
#endif
#if TC_ENABLE_CHACHA20
template class tiny_crypto::detail::stream_cipher<TC_ChaCha20_ctx, uint32_t, TC_ChaCha20_init,
                                                  TC_ChaCha20_xor, TC_ChaCha20_ctx_clear>;
#endif
#if TC_ENABLE_SALSA20
template class tiny_crypto::detail::stream_cipher<TC_Salsa20_ctx, uint64_t, TC_Salsa20_init,
                                                  TC_Salsa20_xor, TC_Salsa20_ctx_clear>;
#endif

/* Declare every wrapper class and call every array-deduced template that the
 * main function does not reach. The object is compiled and never run. */
int tiny_crypto_cpp_template_compile(uint8_t* data, size_t length, TC_work_budget& budget,
                                     size_t& work);
int tiny_crypto_cpp_template_compile(uint8_t* data, size_t length, TC_work_budget& budget,
                                     size_t& work)
{
  namespace tc = tiny_crypto;
  const tc::bytes in = {data, length};
  uint8_t block[16] = {0};
  uint8_t wide[133] = {0};
  const tc::bytes parts[2] = {in, in};
  tc::bytes slots[2] = {in, in};
  size_t count = 0;
  int failures = 0;
#if TC_ENABLE_BLOWFISH
  tc::Blowfish blowfish;
  failures += blowfish.init(in) != TC_OK;
#endif
#if TC_ENABLE_LRP
  tc::LRP lrp;
  failures += lrp.init(in, 0) != TC_OK;
#endif
  tc::AESBlockKey block_key;
  failures += block_key.init(block) != TC_OK;
  tc::AES aes;
  failures += aes.encrypt_ecb(block) != TC_OK;
  failures += aes.decrypt_ecb(block) != TC_OK;
  tc::GCM gcm;
  failures += gcm.aad_update(block) != TC_OK;
  tc::AESCMAC cmac;
  failures += cmac.set_iv(block) != TC_OK;
  tc::AESDynamic dynamic;
  failures += dynamic.cbc_encrypt(block, block) != TC_OK;
  failures += dynamic.cbc_decrypt(block, block) != TC_OK;
  uint8_t des_block[8] = {0};
  tc::DES des;
  failures += des.encrypt_ecb(des_block) != TC_OK;
  failures += des.decrypt_ecb(des_block) != TC_OK;
  failures += des.encrypt_cbc(des_block) != TC_OK;
  failures += des.decrypt_cbc(des_block) != TC_OK;
  failures += des.encrypt_cbc_inverse(des_block) != TC_OK;
  failures += des.decrypt_cbc_inverse(des_block) != TC_OK;
  failures += des.encrypt_cfb64(des_block) != TC_OK;
  failures += des.decrypt_cfb64(des_block) != TC_OK;
  failures += des.encrypt_cfb8(des_block) != TC_OK;
  failures += des.decrypt_cfb8(des_block) != TC_OK;
  failures += des.xcrypt_ctr(des_block) != TC_OK;
  failures += des.xcrypt_ofb(des_block) != TC_OK;
  tc::DESCMAC des_cmac;
  failures += des_cmac.set_iv(des_block) != TC_OK;
  tc::HMAC_SHA256 hmac;
  failures += hmac.init(block) != TC_OK;
  failures += hmac.update(block) != TC_OK;
  tc::GZIPDecoder gzip;
  failures += gzip.decode(block, work, wide, count) != TC_GZIP_OK;
  const tc::apdu_command command = {{data, 0}, 0, 0x00, 0xa4, 0x04, 0x00};
  tc::apdu_response response = {};
  tc::APDUChannel channel;
  failures +=
      tc::apdu_proprietary_command_encode(command, TC_APDU_SHORT, block, count) != TC_APDU_OK;
  failures += channel.transceive(command, wide, response) != TC_APDU_OK;
  failures += channel.transceive_proprietary(command, wide, response) != TC_APDU_OK;
  tc::APDUExchange exchange;
  tc::apdu_transmission send = {};
  failures += exchange.begin(channel, command, {data, length}, send) != TC_APDU_OK;
  static tc::ec_workspace points;
  failures += tc::ec_point_add(TC_EC_P256, in, in, wide, points, budget) != TC_RESULT_OK;
  failures += tc::ec_point_multiply(TC_EC_P256, in, in, wide, points, budget) != TC_RESULT_OK;
  TC_TLV_frame frames[4];
  const TC_TLV_limits limits = {length, length, 32, 4};
  const TC_TLV_frames frame_span = {frames, 4};
  tc::TLVReader tlv_reader;
  failures += tlv_reader.init(block, TC_TLV_DER, limits) != TC_TLV_OK;
  const TC_LDS_security_object security = {};
  int matched = 0;
  failures +=
      tc::lds::check_hash(security, 1, parts, limits, frame_span, work, matched) != TC_TLV_OK;
  {
    const TC_PIV_inventory inventory = {};
    static TC_PIV_crl_target_workspace target_scratch;
    TC_X509_crl_target targets[2];
    failures += tc::piv_card_crl_targets(inventory, limits, target_scratch, work, targets, count) !=
                TC_PIV_OK;
  }
  failures += tc::scp11::read_certificate_chain(in, slots, count) != TC_TLV_OK;
  namespace x509 = tc::x509;
  const x509::limits bounds{length, length, 32, 4};
  tc::bytes oids[4];
  const auto scratch = x509::make_workspace(frames, oids);
  x509::PolicyReader policies;
  failures += policies.init(in, bounds, slots) != TC_TLV_OK;
  failures += x509::read_extended_key_usage(in, bounds, slots, count) != TC_TLV_OK;
  x509::crl_record records[2];
  x509::crl_index index{};
  failures += x509::index_crls(parts, bounds, scratch, work, records, index) != TC_TLV_OK;
  x509::StoreSlot store_slot;
  x509::StoreReader store_reader;
  x509::Store store;
  failures += store.publish(store.revision(), store_slot) != TC_TLV_OK;
  failures += store.acquire(store_reader) != TC_TLV_OK;
  failures += store_reader.release() != TC_TLV_OK;
  failures += store_slot.discard() != TC_TLV_OK;
  {
    x509::CrlPreparation preparation;
    const TC_source source = {};
    const x509::crl_target targets[1] = {};
    const x509::crl_prepare_options options = {};
    const x509::crl_prepare_workspace crl_scratch = {};
    x509::crl_record record{};
    failures += preparation.begin(source, targets, options, crl_scratch, work) != TC_TLV_OK;
    failures += preparation.prepare(in, targets, options, crl_scratch, work, record) != TC_TLV_OK;
  }
  const x509::revocation_options revocation = {};
  const x509::revocation_workspace revocation_scratch = {};
  x509::revocation_report revocation_report{};
  failures += x509::check_revocation(parts, revocation, revocation_scratch, work,
                                     revocation_report) != TC_TLV_OK;
  x509::ocsp_response ocsp{};
  failures += x509::read_ocsp_response(in, bounds, frames, 1, work, ocsp) != TC_TLV_OK;
  const x509::store_anchor anchor = {};
  const x509::path_options path = {};
  const x509::path_workspace path_scratch = {};
  x509::path_report path_report{};
  failures += x509::validate_path(parts, anchor, path, path_scratch, path_report) != TC_TLV_OK;
  const TC_DER_algorithm algorithm = {};
  const x509::public_key key = {};
  const x509::signature_provider provider = {};
  failures +=
      x509::verify_message(parts, algorithm, in, key, provider, work) != TC_X509_SIGNATURE_VALID;
  return failures;
}

/* Instantiate every wrapper class and the array-deduced member templates.
 * The object is compiled and never run, so each result is only returned. */
int tiny_crypto_cpp_header_compile(uint8_t* data, size_t length)
{
  const tiny_crypto::bytes in = {data, length};
  const tiny_crypto::buffer out = {data, length};
  uint8_t block[16] = {0};
  int failures = 0;
  (void)in;
  (void)out;
  (void)block;
#if TC_ENABLE_AAMVA && TC_FORMAT_SELECTED(AAMVA_SUBFILE) && TC_FORMAT_SELECTED(AAMVA_FIELD)
  {
    tiny_crypto::bytes subfile{}, field{};
    failures += tiny_crypto::aamva::find_subfile(in, "ID", subfile) != TC_TLV_OK;
    failures += tiny_crypto::aamva::find_field(subfile, "DAQ", field) != TC_TLV_OK;
  }
#endif
#if TC_ENABLE_FASCN && TC_FORMAT_SELECTED(FASCN_READ) && TC_FORMAT_SELECTED(FASCN_WRITE)
  {
    tiny_crypto::fascn::fields fields{};
    uint8_t encoded[TC_FASCN_BYTES]{};
    failures += tiny_crypto::fascn::read(in, fields) != TC_TLV_OK;
    failures += tiny_crypto::fascn::write(fields, encoded) != TC_TLV_OK;
  }
#endif
#if TC_CRC_ENABLE_16
  uint16_t crc16 = TC_CRC16_ISO14443A_INIT;
  failures += tiny_crypto::crc16_update(crc16, in) != TC_OK;
#endif
#if TC_CRC_ENABLE_32
  uint32_t crc32 = TC_CRC32_INIT;
  failures += tiny_crypto::crc32_update(crc32, in) != TC_OK;
#endif
#if TC_AN10922_HAVE_AES
  failures += tiny_crypto::an10922_diversify(TC_AN10922_AES128, in, in, block) != TC_OK;
#endif
#if TC_X509_EXPOSE_CERTIFICATE_READ
  {
    namespace x509 = tiny_crypto::x509;
    const x509::limits bounds{length, length, 32, 4};
    TC_TLV_frame frames[4];
    tiny_crypto::bytes oids[4];
    const auto scratch = x509::make_workspace(frames, oids);
    x509::certificate cert{};
    failures += x509::read_certificate(in, bounds, scratch, cert) != TC_OK;
#if TC_X509_EXT_SELECTED(ITERATE)
    x509::ExtensionReader reader;
    x509::extension item{};
    failures += reader.init(cert.extensions, bounds) != TC_OK;
    failures += reader.next(item) != TC_OK;
#endif
#if TC_ENABLE_X509_CRL_READ
    x509::crl list{};
    size_t budget = 1024;
    failures += x509::read_crl(in, bounds, frames, budget, list) != TC_OK;
#endif
  }
#endif
#if TC_CCL_SELECTED(SNAPSHOT) && TC_CCL_SELECTED(INDEX_MEMORY)
  {
    namespace ccl = tiny_crypto::twic_ccl;
    ccl::Index index;
    ccl::Slot slot;
    ccl::Store store;
    ccl::Reader reader;
    int listed = 0;
    failures += index.from_memory(in, 1) != TC_OK;
    failures += slot.prepare(index, {1, 1}) != TC_OK;
    failures += store.publish(store.revision(), slot) != TC_OK;
    failures += store.acquire(reader) != TC_OK;
    failures += reader.contains(in, 1, listed) != TC_OK;
  }
#endif
#if TC_ENABLE_AES
  tiny_crypto::AES aes;
  failures += aes.init(block) != TC_OK;
#if TC_AES_ENABLE_CBC || TC_AES_ENABLE_CTR || TC_AES_ENABLE_OFB
  failures += aes.init(in, in) != TC_OK;
  failures += aes.init(block, block) != TC_OK;
  failures += aes.set_iv(block) != TC_OK;
#endif
#if TC_AES_ENABLE_CBC
  failures += aes.encrypt_cbc(block) != TC_OK;
#endif
#if TC_AES_ENABLE_CTR
  failures += aes.xcrypt_ctr(block) != TC_OK;
#endif
#if TC_AES_ENABLE_OFB
  failures += aes.xcrypt_ofb(block) != TC_OK;
#endif
#if TC_AES_ENABLE_GCM
  tiny_crypto::GCM gcm;
  failures += gcm.init(in, in) != TC_OK;
  failures += gcm.init(block, in) != TC_OK;
  failures += gcm.init_short_tag(block, in, 4) != TC_OK;
  failures += gcm.encrypt_update(block) != TC_OK;
  failures += gcm.encrypt_finish(block) != TC_OK;
  gcm.clear();
#endif
#if TC_AES_ENABLE_CMAC
  tiny_crypto::AESCMAC aes_cmac;
  failures += aes_cmac.init(block) != TC_OK;
  failures += aes_cmac.update(block) != TC_OK;
  failures += aes_cmac.finish(block) != TC_OK;
  failures += tiny_crypto::aes_cmac_verify(in, in, in) != TC_OK;
#endif
#if TC_AES_ENABLE_DYNAMIC
  tiny_crypto::AESDynamic dynamic;
  failures += dynamic.init(block) != TC_OK;
  tiny_crypto::AESDynamicCMAC dynamic_cmac;
  failures += dynamic_cmac.init(block) != TC_OK;
  failures += dynamic_cmac.update(block) != TC_OK;
#endif
#if TC_AES_ENABLE_KW
  size_t kw_length = 0;
  failures += tiny_crypto::aes_kw_wrap(in, in, {block, sizeof block}) != TC_OK;
  failures += tiny_crypto::aes_kw_unwrap(in, in, {block, sizeof block}) != TC_OK;
  failures += tiny_crypto::aes_kwp_wrap(in, in, {block, sizeof block}) != TC_OK;
  failures += tiny_crypto::aes_kwp_unwrap(in, in, {block, sizeof block}, kw_length) != TC_OK;
#endif
#endif
#if TC_ENABLE_DES
  uint8_t des_block[8] = {0};
  tiny_crypto::DES des;
  failures += des.init(des_block) != TC_OK;
#if TC_DES_NEEDS_IV
  failures += des.init(in, in) != TC_OK;
  failures += des.init(des_block, des_block) != TC_OK;
  failures += des.set_iv(des_block) != TC_OK;
#endif
#if TC_DES_ENABLE_CFB1
  failures += des.encrypt_cfb1(des_block, 8) != TC_OK;
#endif
#if TC_DES_ENABLE_CMAC
  tiny_crypto::DESCMAC des_cmac;
  failures += des_cmac.init(des_block) != TC_OK;
  failures += des_cmac.update(des_block) != TC_OK;
  failures += des_cmac.finish(des_block) != TC_OK;
  failures += tiny_crypto::des_cmac_verify(in, in, in) != TC_OK;
#endif
#if TC_DES_ENABLE_ISO9797
  tiny_crypto::DESISO9797 iso9797;
  failures += iso9797.init(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, block) != TC_OK;
  failures += iso9797.update(des_block) != TC_OK;
  failures += iso9797.finish(des_block) != TC_OK;
  failures += tiny_crypto::des_iso9797_verify(TC_DES_ISO9797_ALG1, TC_DES_ISO9797_PAD1, in, in,
                                              in) != TC_OK;
#endif
#endif
#if TC_ENABLE_SHA256
  tiny_crypto::SHA256 hash;
  failures += hash.update(block) != TC_OK;
#if TC_ENABLE_HMAC
  tiny_crypto::HMAC_SHA256 hmac(block);
  failures += hmac.update(block) != TC_OK;
#endif
#endif
#if TC_ENABLE_MD5
  tiny_crypto::MD5 md5;
  failures += md5.update(block) != TC_OK;
#endif
#if TC_ENABLE_KMAC256
  tiny_crypto::KMAC256 kmac;
  failures += kmac.init(in) != TC_OK;
#endif
#if TC_ENABLE_GZIP
  tiny_crypto::GZIPDecoder gzip;
  (void)gzip;
#endif
#if TC_ENABLE_DRBG
  tiny_crypto::DRBG generator;
  failures += generator.generate(tiny_crypto::buffer{block, sizeof block}) != TC_DRBG_ARGUMENT;
#endif
#if TC_ENABLE_RSA
  TC_RSA_word rsa_words[4];
  const tiny_crypto::rsa_workspace rsa_workspace = tiny_crypto::rsa_workspace_for(rsa_words);
  const tiny_crypto::rsa_public_key rsa_key = {in, in};
  TC_work_budget rsa_work = {0};
  failures += tiny_crypto::rsa_raw_public(rsa_key, in, rsa_workspace, block, rsa_work) != TC_RSA_OK;
  failures += tiny_crypto::rsa_workspace_words(TC_RSA_OPERATION_RAW_PUBLIC, 1024) == 0;
#endif
#if TC_ENABLE_PIV_SM
  tiny_crypto::PIVSM session;
  tiny_crypto::piv_sm_workspace sm_workspace{};
  const tiny_crypto::piv_sm_unprotect_request sm_response{};
  size_t sm_length = 0;
  failures += session.unprotect(sm_response, tiny_crypto::buffer{block, sizeof block}, sm_length,
                                sm_workspace) != TC_ERROR;
#endif
#if TC_ENABLE_X509
  TC_RSA_result (*validate)(const TC_RSA_private_key*, TC_RSA_exponent_policy,
                            const TC_RSA_workspace*, TC_RSA_execution*) =
      TC_RSA_validate_private_key;
  tiny_crypto::rsa_result (*validate_cpp)(
      const tiny_crypto::rsa_private_key&, const tiny_crypto::rsa_workspace&,
      tiny_crypto::rsa_execution&, TC_RSA_exponent_policy) = tiny_crypto::rsa_validate_private_key;
  (void)validate;
  (void)validate_cpp;
#if defined(__AVR__)
  static_assert(sizeof(size_t) == 2, "AVR size_t must be 16-bit");
  static_assert(sizeof(uint32_t) == 4, "RSA validation work must be 32-bit");
#endif
  TC_X509_public_key key = {};
  (void)key;
  TC_key_challenge_options challenge_options = {};
  TC_key_challenge_workspace challenge_workspace = {};
  (void)challenge_options;
  (void)challenge_workspace;
  TC_TLV_frame frames[4];
  TC_bytes oids[4], policies[4];
  uint32_t left[8], right[6];
  uint8_t matched[2];
  TC_X509_policy_node nodes[4];
  TC_X509_policy_edge edges[4];
  TC_X509_policy_expected expected[4];
  TC_X509_policy_mapping mappings[4];
  TC_X509_certificate certificates[4];
  TC_X509_extension_summary summaries[4];
  TC_X509_path_workspace workspace =
      TC_X509_PATH_WORKSPACE_INIT(frames, oids, left, right, matched, nodes, edges, expected,
                                  mappings, policies, certificates, summaries);
  (void)workspace;
#if TC_ENABLE_X509_PATH
  static TC_X509_path_storage path_arena[256];
  const TC_X509_path_capacity path_capacity = {4, 4, 8, 2, 4, 4, 4, 4, 4, 4};
  const TC_buffer path_buffer = {reinterpret_cast<uint8_t*>(path_arena), sizeof path_arena};
  TC_X509_path_workspace arena_workspace = {};
  size_t path_bytes = 0;
  if (TC_X509_path_workspace_size(&path_capacity, &path_bytes) != TC_RESULT_OK ||
      path_bytes > sizeof path_arena ||
      TC_X509_path_workspace_init(&path_capacity, path_buffer, &arena_workspace) != TC_RESULT_OK)
    ++failures;
#endif
#endif
#if TC_ENABLE_DER && (TC_DER_OPERATIONS & TC_DER_OP_ALGORITHM_IDENTIFIER)
  {
    tiny_crypto::der::algorithm id{};
    failures += tiny_crypto::der::read_algorithm_identifier(in, id) != TC_TLV_OK;
  }
#endif
#if TC_ENABLE_TLV && TC_TLV_CURSOR_PROFILES
  tiny_crypto::TLVReader reader;
  (void)reader;
#endif
#if TC_ENABLE_TLV && TC_TLV_ENABLE_STREAM && TC_TLV_STREAM_PROFILES
  {
    TC_TLV_frame stream_frames[4];
    tiny_crypto::TLVStream stream;
    failures += stream.init(TC_TLV_DER, {length, length, 32, 4},
                            tiny_crypto::tlv::make_frames(stream_frames)) != TC_TLV_OK;
    failures += stream.feed(in) != TC_TLV_OK;
    failures += stream.finish() != TC_TLV_OK;
  }
#endif
#if TC_ENABLE_APDU
  {
    static const uint8_t answer[] = {0x90, 0x00};
    const tiny_crypto::apdu_command command = {{answer, 0}, 0, 0x00, 0xa4, 0x04, 0x00};
    uint8_t encoded[TC_APDU_HEADER_BYTES];
    size_t written = 0;
    tiny_crypto::apdu_response response = {};
    tiny_crypto::APDUChannel channel;
    if (tiny_crypto::apdu_command_encode(command, TC_APDU_SHORT, encoded, written) != TC_APDU_OK ||
        tiny_crypto::apdu_response_read({answer, sizeof answer}, response) != TC_APDU_OK ||
        tiny_crypto::apdu_status_classify(response.sw) != TC_APDU_SW_SUCCESS ||
        channel.exchanges_left() != 0 || channel.native() == nullptr)
      ++failures;
  }
#endif
#if TC_ENABLE_PIV_COMMAND
  {
    tiny_crypto::PIVLink link;
    if (link.status() != 0 || link.info().application != TC_PIV_APPLICATION_NONE ||
        tiny_crypto::piv_status_classify(0x6a82, TC_PIV_COMMAND_GET_DATA, TC_PIV_APPLICATION_PIV) !=
            TC_PIV_SW_NOT_FOUND)
      ++failures;
  }
#endif
#if TC_ENABLE_PIV_SM_APDU
  {
    // The session outlives the link that borrows it.
    tiny_crypto::PIVSM link_session;
    tiny_crypto::PIVLink link;
    tiny_crypto::piv_sm_workspace link_workspace{};
    if (link_session.native() == nullptr ||
        tiny_crypto::piv_link_secure(link, link_workspace, tiny_crypto::buffer{data, length}) !=
            TC_PIV_ARGUMENT)
      ++failures;
    tiny_crypto::piv_link_unsecure(link);
  }
#endif
#if TC_ENABLE_PIV_VCI
  {
    tiny_crypto::PIVLink link;
    tiny_crypto::piv_discovery discovery{};
    tiny_crypto::piv_vci_mode mode = TC_PIV_VCI_PAIRED;
    if (tiny_crypto::piv_discovery_get(link, TC_PIV_DISCOVERY_PIV,
                                       tiny_crypto::buffer{data, length},
                                       discovery) != TC_PIV_ARGUMENT ||
        tiny_crypto::piv_vci_establish(link, discovery, tiny_crypto::bytes{nullptr, 0}, mode) !=
            TC_PIV_ARGUMENT)
      ++failures;
  }
#endif
#if TC_ENABLE_PIV_CATALOG
  {
    tiny_crypto::PIVLink link;
    tiny_crypto::piv_object objects[TC_PIV_CATALOG_PIV_OBJECTS];
    tiny_crypto::PIVInventory inventory(objects);
    size_t work = 0;
    if (inventory.read(link, nullptr, tiny_crypto::buffer{data, length}, work) != TC_PIV_ARGUMENT ||
        tiny_crypto::piv_catalog_count(TC_PIV_APPLICATION_PIV, TC_PIV_CARD) !=
            TC_PIV_CATALOG_PIV_OBJECTS)
      ++failures;
  }
#endif
#if TC_ENABLE_PIV_KEY_PROOF
  {
    tiny_crypto::PIVLink link;
    const tiny_crypto::piv_key_proof_request request{};
    const TC_X509_signature_provider provider{};
    static tiny_crypto::piv_key_proof_workspace proof_workspace;
    TC_work_budget work{0};
    if (tiny_crypto::piv_key_prove(link, request, TC_random_source{nullptr, nullptr}, provider,
                                   proof_workspace, work) != TC_PIV_ARGUMENT)
      ++failures;
  }
#endif
#if TC_ENABLE_PIV_CARD_CHECK
  {
    static tiny_crypto::piv_card_report report;
    static tiny_crypto::piv_card_check_workspace check_workspace;
    const tiny_crypto::piv_card_check_request request{};
    const tiny_crypto::piv_check_requirement required[] = {{TC_PIV_CHECK_CHUID, 0, 0}};
    size_t work = 0;
    if (tiny_crypto::piv_card_check(request, check_workspace, work, report) != TC_PIV_ARGUMENT ||
        tiny_crypto::piv_card_report_accepts(report, required))
      ++failures;
  }
#endif
  return failures;
}
