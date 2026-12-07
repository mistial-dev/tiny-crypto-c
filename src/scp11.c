/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */

#include <string.h>
#include <tiny_crypto/aes_dynamic.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/scp.h>
#include "internal.h"
#include "scp_buffer_internal.h"
#include "tlv_internal.h"

#if TC_SCP_ENABLE_11
#include "scp11_internal.h"
#include "pki_budget_internal.h"
#include "ec_internal.h"

#define TC_SCP11_KEY_DATA_MAX (5u * 32u)
#define TC_SCP11_SHARED_INFO_PREFIX_BYTES 3u

TC_SCP_result TC_SCP11_implementation_parse(TC_bytes encoded, TC_SCP11_implementation* out)
{
  uint8_t first;
  uint8_t second;
  if (out == NULL)
    return TC_SCP_ARGUMENT;
  if (!tc_internal_span_valid(encoded.data, encoded.length) ||
      (encoded.length != 1 && encoded.length != 2)) {
    *out = (TC_SCP11_implementation){0};
    return TC_SCP_ARGUMENT;
  }
  first = encoded.data[0];
  second = encoded.length == 2 ? encoded.data[1] : 0;
  *out = (TC_SCP11_implementation){0};

  /* ISO OID continuation is encoded in the high bit of each octet. */
  if (((first & 0x80u) != 0) != (encoded.length == 2) || (second & 0x80u))
    return TC_SCP_INVALID;
  if (second & 0x78u)
    return TC_SCP_UNSUPPORTED;
  if (!(first & 0x13u) || (second & 0x06u) == 0x04u)
    return TC_SCP_INVALID;
  if (((first & 0x20u) && !(first & 0x10u)) || ((second & 0x01u) && !(first & 0x01u)))
    return TC_SCP_INVALID;

  out->mode = (first & 0x40u) ? TC_SCP03_S16 : TC_SCP03_S8;
  out->variants = (first & 0x01u ? TC_SCP11_SUPPORT_A : 0) |
                  (first & 0x02u ? TC_SCP11_SUPPORT_B : 0) |
                  (first & 0x10u ? TC_SCP11_SUPPORT_C : 0);
  out->capabilities =
      (first & 0x04u ? TC_SCP11_PERSISTENT_OCE_KEY : 0) |
      (first & 0x08u ? TC_SCP11_CERTIFICATE_CHAIN : 0) | (first & 0x20u ? TC_SCP11_BF20_C : 0) |
      (second & 0x01u ? TC_SCP11_BF20_A : 0) | (second & 0x02u ? TC_SCP11_X509_CERTIFICATES : 0) |
      (second & 0x04u ? 0 : TC_SCP11_GP_CERTIFICATES);
  return TC_SCP_OK;
}

static int scp11_span_valid(TC_bytes span)
{
  return tc_internal_span_valid(span.data, span.length);
}

static TC_status scp11_x963_block(TC_bytes shared_secret, TC_bytes shared_info, uint32_t block,
                                  uint8_t digest[TC_SHA256_DIGESTLEN])
{
  struct TC_SHA256_ctx hash;
  uint8_t counter[4] = {(uint8_t)(block >> 24), (uint8_t)(block >> 16), (uint8_t)(block >> 8),
                        (uint8_t)block};
  TC_status status = TC_SHA256_init(&hash);
  if (status == TC_OK)
    status = TC_SHA256_update(&hash, shared_secret);
  if (status == TC_OK)
    status = TC_SHA256_update(&hash, (TC_bytes){counter, sizeof counter});
  if (status == TC_OK)
    status = TC_SHA256_update(&hash, shared_info);
  if (status == TC_OK)
    status = TC_SHA256_final(&hash, digest);
  else
    TC_SHA256_ctx_clear(&hash);
  TC_secure_zero(counter, sizeof counter);
  return status;
}

/* Stream the derived bytes across outputs without assembling the complete
 * key material in a temporary buffer. */
static TC_status scp11_x963_write(TC_bytes shared_secret, TC_bytes shared_info,
                                  const TC_buffer* outputs, size_t count)
{
  uint8_t digest[TC_SHA256_DIGESTLEN];
  size_t used = sizeof digest;
  uint32_t block = 1;
  for (size_t i = 0; i < count; ++i) {
    const TC_buffer output = outputs[i];
    size_t offset = 0;
    while (offset < output.capacity) {
      if (used == sizeof digest) {
        if (scp11_x963_block(shared_secret, shared_info, block++, digest) != TC_OK) {
          TC_secure_zero(digest, sizeof digest);
          return TC_ERROR;
        }
        used = 0;
      }
      size_t take = output.capacity - offset;
      if (take > sizeof digest - used)
        take = sizeof digest - used;
      memcpy(output.data + offset, digest + used, take);
      offset += take;
      used += take;
    }
  }
  TC_secure_zero(digest, sizeof digest);
  return TC_OK;
}

TC_SCP_result TC_SCP11_x963_sha256(TC_bytes shared_secret, TC_bytes shared_info, TC_buffer key_data)
{
  if (shared_secret.length == 0 || !scp11_span_valid(shared_secret) ||
      !scp11_span_valid(shared_info) || key_data.capacity == 0 ||
      !tc_internal_span_valid(key_data.data, key_data.capacity))
    return TC_SCP_ARGUMENT;
  if (key_data.capacity > TC_SCP11_KEY_DATA_MAX)
    return TC_SCP_LIMIT;
  if (!tc_internal_ranges_disjoint(key_data.data, key_data.capacity, shared_secret.data,
                                   shared_secret.length) ||
      !tc_internal_ranges_disjoint(key_data.data, key_data.capacity, shared_info.data,
                                   shared_info.length))
    return TC_SCP_ARGUMENT;

  if (scp11_x963_write(shared_secret, shared_info, &key_data, 1) != TC_OK) {
    TC_secure_zero(key_data.data, key_data.capacity);
    return TC_SCP_ERROR;
  }
  return TC_SCP_OK;
}

static int scp11_disjoint(TC_bytes first, TC_bytes second)
{
  return tc_internal_ranges_disjoint(first.data, first.length, second.data, second.length);
}

static size_t scp11_point_header(uint8_t header[5], size_t length)
{
  static const uint8_t tag[] = {0x5f, 0x49};
  return (size_t)(tc_tlv_header_write(header, tag, sizeof tag, length) - header);
}

static const uint8_t scp11_receipt_header[] = {0x86, TC_AES_BLOCKLEN};

size_t TC_SCP11_auth_response_size(TC_EC_curve curve)
{
  const size_t width = tc_ec_scp11_coordinate_bytes(curve);
  if (width == 0)
    return 0;
  const size_t point_length = 1 + 2 * width;
  return tc_tlv_header_size(2, point_length) + point_length + sizeof scp11_receipt_header +
         TC_AES_BLOCKLEN;
}

static TC_SCP_result scp11_auth_response_encode(TC_EC_curve curve, TC_bytes sd_public,
                                                TC_bytes receipt, TC_buffer output, size_t* written,
                                                TC_bytes* encoded_receipt)
{
  uint8_t header[5];
  size_t width = tc_ec_scp11_coordinate_bytes(curve);
  size_t header_length;
  size_t point_end;
  size_t total;
  if (written == NULL || !scp11_span_valid(sd_public) || !scp11_span_valid(receipt) ||
      !tc_internal_span_valid(output.data, output.capacity))
    return TC_SCP_ARGUMENT;
  if (width == 0)
    return TC_SCP_UNSUPPORTED;
  if (sd_public.length != 1 + 2 * width || sd_public.data[0] != 0x04 ||
      receipt.length != TC_AES_BLOCKLEN)
    return TC_SCP_INVALID;
  header_length = scp11_point_header(header, sd_public.length);
  point_end = header_length + sd_public.length;
  total = TC_SCP11_auth_response_size(curve);
  if (output.capacity < total)
    return TC_SCP_LIMIT;

  const TC_bytes wire = {output.data, total};
  const TC_bytes count = {(const uint8_t*)written, sizeof *written};
  if (!scp11_disjoint(wire, sd_public) || !scp11_disjoint(wire, receipt) ||
      !scp11_disjoint(wire, count) || !scp11_disjoint(count, sd_public) ||
      !scp11_disjoint(count, receipt))
    return TC_SCP_ARGUMENT;
  memcpy(output.data, header, header_length);
  memcpy(output.data + header_length, sd_public.data, sd_public.length);
  memcpy(output.data + point_end, scp11_receipt_header, sizeof scp11_receipt_header);
  uint8_t* encoded = output.data + point_end + sizeof scp11_receipt_header;
  memcpy(encoded, receipt.data, receipt.length);
  *written = total;
  if (encoded_receipt)
    *encoded_receipt = (TC_bytes){encoded, receipt.length};
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_auth_response_data(TC_EC_curve curve, TC_bytes sd_public, TC_bytes receipt,
                                          TC_buffer output, size_t* written)
{
  return scp11_auth_response_encode(curve, sd_public, receipt, output, written, NULL);
}

TC_SCP_result TC_SCP11_auth_response_parse(TC_EC_curve curve, TC_bytes input,
                                           TC_SCP11_auth_response* out)
{
  uint8_t header[5];
  size_t width = tc_ec_scp11_coordinate_bytes(curve);
  size_t point_length;
  size_t header_length;
  size_t point_end;
  if (out == NULL || !scp11_span_valid(input) ||
      !scp11_disjoint(input, (TC_bytes){(const uint8_t*)out, sizeof *out}))
    return TC_SCP_ARGUMENT;
  if (width == 0)
    return TC_SCP_UNSUPPORTED;
  point_length = 1 + 2 * width;
  header_length = scp11_point_header(header, point_length);
  point_end = header_length + point_length;
  if (input.length != point_end + sizeof scp11_receipt_header + TC_AES_BLOCKLEN ||
      memcmp(input.data, header, header_length) != 0 || input.data[header_length] != 0x04 ||
      memcmp(input.data + point_end, scp11_receipt_header, sizeof scp11_receipt_header) != 0)
    return TC_SCP_INVALID;
  out->sd_public = (TC_bytes){input.data + header_length, point_length};
  out->receipt = (TC_bytes){input.data + point_end + sizeof scp11_receipt_header, TC_AES_BLOCKLEN};
  return TC_SCP_OK;
}

static int scp11_auth_parameters_valid(const TC_SCP11_auth_parameters* parameters)
{
  const uint8_t usage = parameters->key_usage;
  const uint8_t length = parameters->key_length;
  return (usage == 0x34 || usage == 0x3c ||
          (parameters->variant == TC_SCP11_C && (usage == 0x1c || usage == 0x74))) &&
         (length == 16 || length == 24 || length == 32) && parameters->key_version <= 127 &&
         ((parameters->ca_klcc_id.length != 0) ==
          (parameters->variant != TC_SCP11_B && parameters->key_version == 0));
}

static TC_SCP_result scp11_shared_info_size(TC_SCP11_variant variant, const size_t lengths[3],
                                            size_t* required)
{
  const size_t id_count = lengths[0] == 0 ? 0 : (variant == TC_SCP11_C ? 2 : 3);
  size_t length = TC_SCP11_SHARED_INFO_PREFIX_BYTES;
  for (size_t i = 0; i < 3; ++i) {
    if ((lengths[i] != 0) != (i < id_count))
      return TC_SCP_INVALID;
    if (lengths[i] > UINT8_MAX)
      return TC_SCP_LIMIT;
    if (i < id_count)
      length += 1 + lengths[i];
  }
  /* At most three identifiers of 255 bytes and their length octets. */
  *required = length;
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_handshake_scratch_size(TC_EC_curve curve, TC_SCP11_variant variant,
                                              size_t host_id_length, size_t sin_or_group_length,
                                              size_t sdin_length, size_t* required)
{
  if (required == NULL)
    return TC_SCP_ARGUMENT;
  const size_t width = tc_ec_scp11_coordinate_bytes(curve);
  if (width == 0 || !tc_scp11_variant_enabled(variant))
    return TC_SCP_UNSUPPORTED;
  const size_t lengths[] = {host_id_length, sin_or_group_length, sdin_length};
  size_t info_length;
  const TC_SCP_result result = scp11_shared_info_size(variant, lengths, &info_length);
  if (result != TC_SCP_OK)
    return result;
  if (width > (SIZE_MAX - info_length) / 2u)
    return TC_SCP_LIMIT;
  *required = 2 * width + info_length;
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_shared_info_encode(const TC_SCP11_auth_parameters* parameters,
                                          TC_bytes sin_or_group, TC_bytes sdin, TC_buffer output,
                                          size_t* written)
{
  size_t length;
  size_t i;
  if (parameters == NULL || written == NULL ||
      !tc_internal_span_valid(output.data, output.capacity))
    return TC_SCP_ARGUMENT;
  if (!tc_scp11_variant_enabled(parameters->variant))
    return TC_SCP_UNSUPPORTED;
  if (!scp11_auth_parameters_valid(parameters))
    return TC_SCP_INVALID;
  if (!TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, parameters->key_length))
    return TC_SCP_UNSUPPORTED;
  const TC_bytes ids[] = {parameters->host_id, sin_or_group, sdin};
  const size_t lengths[] = {ids[0].length, ids[1].length, ids[2].length};
  const TC_bytes parameter_bytes = {(const uint8_t*)parameters, sizeof *parameters};
  const TC_bytes count = {(const uint8_t*)written, sizeof *written};
  const TC_bytes wire = {output.data, output.capacity};
  if (!scp11_disjoint(wire, parameter_bytes) || !scp11_disjoint(count, parameter_bytes) ||
      !scp11_disjoint(wire, count))
    return TC_SCP_ARGUMENT;
  for (i = 0; i < sizeof ids / sizeof ids[0]; ++i)
    if (!scp11_span_valid(ids[i]) || !scp11_disjoint(wire, ids[i]) ||
        !scp11_disjoint(count, ids[i]))
      return TC_SCP_ARGUMENT;
  const TC_SCP_result result = scp11_shared_info_size(parameters->variant, lengths, &length);
  if (result != TC_SCP_OK)
    return result;
  if (output.capacity < length)
    return TC_SCP_LIMIT;
  output.data[0] = parameters->key_usage;
  output.data[1] = 0x88;
  output.data[2] = parameters->key_length;
  size_t offset = TC_SCP11_SHARED_INFO_PREFIX_BYTES;
  for (i = 0; i < sizeof ids / sizeof ids[0] && lengths[i] != 0; ++i) {
    output.data[offset++] = (uint8_t)ids[i].length;
    memcpy(output.data + offset, ids[i].data, ids[i].length);
    offset += ids[i].length;
  }
  *written = length;
  return TC_SCP_OK;
}

static int scp11_take_tlv(TC_bytes* input, TC_TLV_element* element)
{
  const TC_TLV_limits limits = {input->length, input->length, 1, 1};
  if (tc_tlv_read_definite(*input, TC_TLV_ISO7816, &limits, element) != TC_TLV_OK)
    return 0;
  input->data += element->encoded.length;
  input->length -= element->encoded.length;
  return 1;
}

static int scp11_take_field(TC_bytes* input, uint32_t tag, TC_bytes* value)
{
  TC_TLV_element element;
  if (!scp11_take_tlv(input, &element) || !tc_tlv_tag_is(&element, tag))
    return 0;
  *value = element.value;
  return 1;
}

TC_SCP_result TC_SCP11_certificate_store_parse(TC_bytes encoded, size_t max_certificates,
                                               TC_SCP11_certificate_store* out)
{
  TC_TLV_element outer;
  TC_SCP11_certificate_store parsed = {0};
  if (out == NULL || !scp11_span_valid(encoded) ||
      !scp11_disjoint(encoded, (TC_bytes){(const uint8_t*)out, sizeof *out}))
    return TC_SCP_ARGUMENT;
  if (!scp11_take_tlv(&encoded, &outer) || encoded.length != 0 || !tc_tlv_tag_is(&outer, 0xbf21) ||
      outer.value.length == 0)
    return TC_SCP_INVALID;

  TC_bytes certificates = outer.value;
  while (certificates.length != 0) {
    TC_TLV_element certificate;
    TC_SCP11_certificate_format format;
    if (parsed.count == max_certificates)
      return TC_SCP_LIMIT;
    if (!scp11_take_tlv(&certificates, &certificate) || certificate.value.length == 0)
      return TC_SCP_INVALID;
    if (tc_tlv_tag_is(&certificate, 0x7f21))
      format = TC_SCP11_CERTIFICATE_GP;
    else if (tc_tlv_tag_is(&certificate, 0x30))
      format = TC_SCP11_CERTIFICATE_X509;
    else
      return TC_SCP_INVALID;
    if (parsed.count != 0 && parsed.format != format)
      return TC_SCP_INVALID;
    parsed.format = format;
    parsed.leaf = certificate.encoded;
    ++parsed.count;
  }
  parsed.intermediates = (TC_bytes){outer.value.data, outer.value.length - parsed.leaf.length};
  *out = parsed;
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_certificate_store_chain(TC_bytes encoded, TC_bytes* chain, size_t capacity,
                                               size_t* count)
{
  TC_SCP11_certificate_store store;
  if (count == NULL || capacity > SIZE_MAX / sizeof *chain || !scp11_span_valid(encoded) ||
      !tc_internal_span_valid(chain, capacity * sizeof *chain))
    return TC_SCP_ARGUMENT;
  const TC_bytes entries = {(const uint8_t*)chain, capacity * sizeof *chain};
  const TC_bytes length = {(const uint8_t*)count, sizeof *count};
  if (!scp11_disjoint(encoded, entries) || !scp11_disjoint(encoded, length) ||
      !scp11_disjoint(entries, length))
    return TC_SCP_ARGUMENT;
  const TC_SCP_result result = TC_SCP11_certificate_store_parse(encoded, capacity, &store);
  if (result != TC_SCP_OK)
    return result;
  TC_bytes remaining = store.intermediates;
  for (size_t i = 0; i + 1 < store.count; ++i) {
    TC_TLV_element certificate;
    if (!scp11_take_tlv(&remaining, &certificate))
      return TC_SCP_ERROR;
    chain[i] = certificate.encoded;
  }
  chain[store.count - 1] = store.leaf;
  *count = store.count;
  return TC_SCP_OK;
}

static int scp11_take_optional(TC_bytes* input, uint32_t tag, TC_bytes* value)
{
  TC_bytes remaining = *input;
  if (!scp11_take_field(&remaining, tag, value))
    return 0;
  *input = remaining;
  return 1;
}

static int scp11_bcd_date(TC_bytes value)
{
  if (value.length != 4)
    return 0;
  for (size_t i = 0; i < value.length; ++i)
    if ((value.data[i] >> 4) > 9 || (value.data[i] & 0x0fu) > 9)
      return 0;
  return 1;
}

TC_SCP_result TC_SCP11_gp_certificate_parse(TC_bytes encoded, TC_SCP11_gp_certificate* out)
{
  TC_SCP11_gp_certificate parsed = {0};
  TC_bytes fields, usage, discretionary, key;
  if (out == NULL || !scp11_span_valid(encoded) ||
      !scp11_disjoint(encoded, (TC_bytes){(const uint8_t*)out, sizeof *out}))
    return TC_SCP_ARGUMENT;
  if (!scp11_take_field(&encoded, 0x7f21, &fields) || encoded.length != 0)
    return TC_SCP_INVALID;

  const TC_bytes body = fields;
  if (!scp11_take_field(&fields, 0x93, &parsed.serial) || parsed.serial.length == 0 ||
      parsed.serial.length > 16 || !scp11_take_field(&fields, 0x42, &parsed.issuer) ||
      parsed.issuer.length == 0 || parsed.issuer.length > 16 ||
      !scp11_take_field(&fields, 0x5f20, &parsed.subject) || parsed.subject.length == 0 ||
      !scp11_take_field(&fields, 0x95, &usage))
    return TC_SCP_INVALID;
  if (usage.length == 2 && usage.data[0] == 0 && usage.data[1] == 0x80)
    parsed.usage = TC_SCP11_GP_KEY_AGREEMENT;
  else if (usage.length == 1 && usage.data[0] == 0x82)
    parsed.usage = TC_SCP11_GP_SIGNATURE_VERIFICATION;
  else
    return TC_SCP_INVALID;
  if (scp11_take_optional(&fields, 0x5f25, &parsed.effective_date) &&
      !scp11_bcd_date(parsed.effective_date))
    return TC_SCP_INVALID;
  if (!scp11_take_field(&fields, 0x5f24, &parsed.expiration_date) ||
      !scp11_bcd_date(parsed.expiration_date))
    return TC_SCP_INVALID;
  if ((scp11_take_optional(&fields, 0x53, &discretionary) ||
       scp11_take_optional(&fields, 0x73, &discretionary)) &&
      (discretionary.length == 0 || discretionary.length > 127))
    return TC_SCP_INVALID;
  if (scp11_take_optional(&fields, 0xbf20, &parsed.authorizations) &&
      parsed.usage != TC_SCP11_GP_KEY_AGREEMENT)
    return TC_SCP_INVALID;
  if (!scp11_take_field(&fields, 0x7f49, &key) || !scp11_take_field(&key, 0xb0, &parsed.point) ||
      parsed.point.length < 3 || parsed.point.length > 133 || !(parsed.point.length & 1u) ||
      parsed.point.data[0] != 0x04 ||
      !scp11_take_field(&key, 0xf0, &parsed.key_parameter_reference) ||
      parsed.key_parameter_reference.length < 1 || parsed.key_parameter_reference.length > 2 ||
      key.length != 0)
    return TC_SCP_INVALID;

  parsed.signed_data = (TC_bytes){body.data, body.length - fields.length};
  if (!scp11_take_field(&fields, 0x5f37, &parsed.signature) || parsed.signature.length == 0 ||
      fields.length != 0)
    return TC_SCP_INVALID;
  *out = parsed;
  return TC_SCP_OK;
}

#if TC_EC_VERIFY_MASK
static TC_SCP_result scp11_gp_verify(const TC_SCP11_gp_certificate* certificate,
                                     TC_EC_curve issuer_curve, TC_hash_algorithm hash,
                                     TC_bytes issuer_point, size_t width,
                                     TC_ECDSA_workspace* workspace, TC_work_budget* work)
{
  uint8_t digest[64];
  size_t digest_length;
  TC_status status;
  if (certificate->signature.length != 2 * width)
    return TC_SCP_INVALID;

  switch (hash) {
#if TC_SHA256_PUBLIC_ONESHOT
  case TC_HASH_SHA256:
    digest_length = TC_SHA256_DIGESTLEN;
    status = TC_SHA256_digest(certificate->signed_data, digest);
    break;
#endif
#if TC_SHA384_PUBLIC_ONESHOT
  case TC_HASH_SHA384:
    digest_length = TC_SHA384_DIGESTLEN;
    status = TC_SHA384_digest(certificate->signed_data, digest);
    break;
#endif
#if TC_SHA512_PUBLIC_ONESHOT
  case TC_HASH_SHA512:
    digest_length = TC_SHA512_DIGESTLEN;
    status = TC_SHA512_digest(certificate->signed_data, digest);
    break;
#endif
  default:
    return TC_SCP_UNSUPPORTED;
  }
  if (status != TC_OK)
    return TC_SCP_ERROR;
  return TC_ECDSA_verify_digest(issuer_curve, issuer_point, (TC_bytes){digest, digest_length},
                                certificate->signature, workspace, work);
}
TC_SCP_result TC_SCP11_gp_certificate_verify_signature(TC_bytes encoded, TC_EC_curve issuer_curve,
                                                       TC_hash_algorithm hash,
                                                       TC_bytes issuer_point,
                                                       TC_ECDSA_workspace* workspace,
                                                       TC_work_budget* work)
{
  TC_SCP11_gp_certificate certificate;
  const size_t width = TC_EC_coordinate_bytes(issuer_curve);
  const TC_bytes scratch = {(const uint8_t*)workspace, sizeof *workspace};
  const TC_bytes budget = {(const uint8_t*)work, sizeof *work};
  if (workspace == NULL || work == NULL || !scp11_span_valid(issuer_point) ||
      !scp11_disjoint(encoded, scratch) || !scp11_disjoint(encoded, budget))
    return TC_SCP_ARGUMENT;
  if (width == 0)
    return TC_SCP_UNSUPPORTED;
  const TC_SCP_result parsed = TC_SCP11_gp_certificate_parse(encoded, &certificate);
  if (parsed != TC_SCP_OK)
    return parsed;
  return scp11_gp_verify(&certificate, issuer_curve, hash, issuer_point, width, workspace, work);
}

#endif

#if TC_EC_VERIFY_MASK && TC_EC_VALIDATE_MASK
static TC_SCP_result scp11_gp_curve(TC_bytes reference, TC_EC_curve* curve)
{
  if (reference.length != 1)
    return TC_SCP_UNSUPPORTED;
  /* GlobalPlatform Amendment E, Table 4-3. */
  switch (reference.data[0]) {
  case 0x00:
    *curve = TC_EC_P256;
    break;
  case 0x01:
    *curve = TC_EC_P384;
    break;
  case 0x02:
    *curve = TC_EC_P521;
    break;
  case 0x03:
    *curve = TC_EC_BRAINPOOL_P256;
    break;
  case 0x05:
    *curve = TC_EC_BRAINPOOL_P384;
    break;
  case 0x07:
    *curve = TC_EC_BRAINPOOL_P512;
    break;
  default:
    return TC_SCP_UNSUPPORTED;
  }
  return TC_SCP_OK;
}

static uint32_t scp11_date_number(TC_bytes bcd)
{
  uint32_t value = 0;
  for (size_t i = 0; i < bcd.length; ++i)
    value = value * 100u + (bcd.data[i] >> 4) * 10u + (bcd.data[i] & 0x0fu);
  return value;
}

static int scp11_valid_date(uint32_t date)
{
  const uint32_t year = date / 10000u;
  return year <= 9999u && tc_internal_calendar_date((unsigned)year, (unsigned)(date / 100u % 100u),
                                                    (unsigned)(date % 100u));
}

static int scp11_equal(TC_bytes left, TC_bytes right)
{
  return left.length == right.length && left.length != 0 &&
         memcmp(left.data, right.data, left.length) == 0;
}

TC_SCP_result TC_SCP11_gp_store_authorize(TC_bytes encoded, size_t max_certificates,
                                          const TC_SCP11_gp_anchor* anchor,
                                          TC_bytes expected_subject, uint32_t today,
                                          TC_ECDSA_workspace* workspace, TC_work_budget* work,
                                          TC_SCP11_gp_certificate* out)
{
  TC_SCP11_certificate_store store;
  TC_SCP11_gp_certificate leaf = {0};
  if (anchor == NULL || out == NULL || workspace == NULL || work == NULL ||
      !scp11_span_valid(encoded) || !scp11_span_valid(expected_subject) ||
      expected_subject.length == 0 || !scp11_valid_date(today) ||
      !scp11_span_valid(anchor->identifier) || anchor->identifier.length == 0 ||
      !scp11_span_valid(anchor->point))
    return TC_SCP_ARGUMENT;
  const TC_bytes writable[] = {{(const uint8_t*)workspace, sizeof *workspace},
                               {(const uint8_t*)work, sizeof *work},
                               {(const uint8_t*)out, sizeof *out}};
  const TC_bytes inputs[] = {encoded,
                             expected_subject,
                             anchor->identifier,
                             anchor->point,
                             {(const uint8_t*)anchor, sizeof *anchor}};
  if (!tc_internal_writes_disjoint(writable, sizeof writable / sizeof writable[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_SCP_ARGUMENT;
  TC_SCP_result result = TC_SCP11_certificate_store_parse(encoded, max_certificates, &store);
  if (result != TC_SCP_OK)
    return result;
  if (store.format != TC_SCP11_CERTIFICATE_GP)
    return TC_SCP_UNSUPPORTED;

  TC_SCP11_gp_anchor issuer = *anchor;
  TC_bytes certificates = store.intermediates;
  for (size_t i = 0; i < store.count; ++i) {
    const int last = i + 1 == store.count;
    TC_bytes certificate = store.leaf;
    if (!last) {
      TC_TLV_element element;
      if (!scp11_take_tlv(&certificates, &element))
        return TC_SCP_INVALID;
      certificate = element.encoded;
    }
    result = TC_SCP11_gp_certificate_parse(certificate, &leaf);
    if (result != TC_SCP_OK)
      return result;
    const uint32_t expiration = scp11_date_number(leaf.expiration_date);
    const uint32_t effective = scp11_date_number(leaf.effective_date);
    const TC_SCP11_gp_usage usage =
        last ? TC_SCP11_GP_KEY_AGREEMENT : TC_SCP11_GP_SIGNATURE_VERIFICATION;
    if (!scp11_equal(leaf.issuer, issuer.identifier) || leaf.usage != usage ||
        !scp11_valid_date(expiration) || today > expiration ||
        (leaf.effective_date.length != 0 && (!scp11_valid_date(effective) || today < effective)) ||
        (last && !scp11_equal(leaf.subject, expected_subject)))
      return TC_SCP_INVALID;

    TC_EC_curve subject_curve;
    result = scp11_gp_curve(leaf.key_parameter_reference, &subject_curve);
    if (result != TC_SCP_OK)
      return result;
    TC_hash_algorithm hash;
    const size_t issuer_width = TC_EC_coordinate_bytes(issuer.curve);
    switch (issuer_width) {
    case 32:
      hash = TC_HASH_SHA256;
      break;
    case 48:
      hash = TC_HASH_SHA384;
      break;
    case 64:
    case 66:
      hash = TC_HASH_SHA512;
      break;
    default:
      return TC_SCP_UNSUPPORTED;
    }
    result =
        scp11_gp_verify(&leaf, issuer.curve, hash, issuer.point, issuer_width, workspace, work);
    if (result != TC_SCP_OK)
      return result;
    issuer = (TC_SCP11_gp_anchor){leaf.subject, leaf.point, subject_curve};
  }
  if (tc_ec_scp11_coordinate_bytes(issuer.curve) == 0)
    return TC_SCP_UNSUPPORTED;
  result = TC_EC_validate_public_key(issuer.curve, leaf.point, &workspace->ec, work);
  if (result != TC_SCP_OK)
    return result;
  *out = leaf;
  return TC_SCP_OK;
}
#endif

TC_SCP_result TC_SCP11_authorizations_parse(TC_bytes value, TC_SCP11_authorizations* out)
{
  TC_SCP11_authorizations parsed = {0};
  if (out == NULL || !scp11_span_valid(value) ||
      !scp11_disjoint(value, (TC_bytes){(const uint8_t*)out, sizeof *out}))
    return TC_SCP_ARGUMENT;
  while (value.length != 0) {
    TC_TLV_element template;
    TC_bytes* destination;
    if (!scp11_take_tlv(&value, &template))
      return TC_SCP_INVALID;
    if (tc_tlv_tag_is(&template, 0xe3))
      destination = &parsed.registry;
    else if (tc_tlv_tag_is(&template, 0xef))
      destination = &parsed.system;
    else
      return TC_SCP_UNSUPPORTED;
    if (destination->data != NULL)
      return TC_SCP_INVALID;
    *destination = template.value;
    TC_bytes rules = template.value;
    /* Validate each rule's framing. Rule interpretation depends on the command. */
    while (rules.length != 0) {
      TC_TLV_element rule;
      if (!scp11_take_tlv(&rules, &rule))
        return TC_SCP_INVALID;
    }
  }
  *out = parsed;
  return TC_SCP_OK;
}

TC_SCP_result tc_scp11_x509_extension_parse(TC_bytes oid, int critical, TC_bytes value,
                                            TC_SCP11_x509_extension* out, size_t* work)
{
  static const uint8_t prefix[] = {0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b,
                                   0x64, 0x00, 0x0a, 0x02, 0x00};
  TC_SCP11_x509_extension parsed = {0};
  TC_TLV_element octets;
  const TC_TLV_limits limits = {value.length, value.length, 1, 1};
  if (out == NULL || !scp11_span_valid(oid) || !scp11_span_valid(value))
    return TC_SCP_ARGUMENT;
  const TC_bytes output = {(const uint8_t*)out, sizeof *out};
  if (!scp11_disjoint(oid, output) || !scp11_disjoint(value, output))
    return TC_SCP_ARGUMENT;
  if (oid.length != sizeof prefix + 1 || memcmp(oid.data, prefix, sizeof prefix) != 0)
    return TC_SCP_UNSUPPORTED;
  const uint8_t object = oid.data[sizeof prefix];
  if (object != 1 && object != 2)
    return TC_SCP_UNSUPPORTED;
  if (work && tc_pki_work_charge(work, value.length) != TC_TLV_OK)
    return TC_SCP_LIMIT;
  if (!critical || tc_tlv_read_definite(value, TC_TLV_DER, &limits, &octets) != TC_TLV_OK ||
      !tc_tlv_tag_is(&octets, 0x04) || octets.encoded.length != value.length)
    return TC_SCP_INVALID;
  if (object == 1) {
    parsed.kind = TC_SCP11_X509_AUTHORIZATION;
    const TC_SCP_result result =
        TC_SCP11_authorizations_parse(octets.value, &parsed.authorizations);
    if (result != TC_SCP_OK)
      return result;
  } else {
    if (octets.value.length == 0)
      return TC_SCP_INVALID;
    parsed.kind = TC_SCP11_X509_SUBJECT_ID;
    parsed.subject_id = octets.value;
  }
  *out = parsed;
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_x509_extension_parse(TC_bytes oid, int critical, TC_bytes value,
                                            TC_SCP11_x509_extension* out)
{
  return tc_scp11_x509_extension_parse(oid, critical, value, out, NULL);
}

TC_SCP_result TC_SCP11_authorizations_match_aid(const TC_SCP11_authorizations* rules,
                                                TC_SCP11_aid_rule rule, TC_bytes aid)
{
  TC_bytes fields;
  int matched = 0;
  if (rules == NULL || !scp11_span_valid(aid) || aid.length < 5 || aid.length > 16)
    return TC_SCP_ARGUMENT;
  switch (rule) {
  case TC_SCP11_AID_LEGACY_INSTALL:
  case TC_SCP11_AID_APPLICATION:
  case TC_SCP11_AID_LOAD_FILE:
    fields = rules->registry;
    break;
  case TC_SCP11_AID_DELETE:
  case TC_SCP11_AID_UPGRADE:
    fields = rules->system;
    break;
  default:
    return TC_SCP_ARGUMENT;
  }
  if (!scp11_span_valid(fields))
    return TC_SCP_ARGUMENT;
  while (fields.length != 0) {
    TC_TLV_element element;
    if (!scp11_take_tlv(&fields, &element))
      return TC_SCP_INVALID;
    if (!tc_tlv_tag_is(&element, (uint32_t)rule))
      continue;
    if (element.value.length < 5 || element.value.length > 16)
      return TC_SCP_INVALID;
    matched |= aid.length >= element.value.length &&
               memcmp(aid.data, element.value.data, element.value.length) == 0;
  }
  return matched ? TC_SCP_OK : TC_SCP_INVALID;
}

static TC_result scp11_find_unique_field(TC_bytes fields, uint8_t tag, TC_bytes* value)
{
  *value = (TC_bytes){NULL, 0};
  while (fields.length != 0) {
    TC_TLV_element element;
    if (!scp11_take_tlv(&fields, &element))
      return TC_RESULT_INVALID;
    if (tc_tlv_tag_is(&element, tag)) {
      if (value->data != NULL)
        return TC_RESULT_INVALID;
      *value = element.value;
    }
  }
  return value->data != NULL ? TC_RESULT_OK : TC_RESULT_END;
}

TC_SCP_result TC_SCP11_authorizations_check_privileges(const TC_SCP11_authorizations* rules,
                                                       TC_bytes requested)
{
  TC_bytes allowed;
  if (rules == NULL || requested.length != 3 || !scp11_span_valid(requested) ||
      !scp11_span_valid(rules->registry))
    return TC_SCP_ARGUMENT;
  if (scp11_find_unique_field(rules->registry, 0xc5, &allowed) != TC_RESULT_OK ||
      allowed.length != 3)
    return TC_SCP_INVALID;
  for (size_t i = 0; i < requested.length; ++i)
    if ((requested.data[i] & allowed.data[i]) != requested.data[i])
      return TC_SCP_INVALID;

  /* Byte 1 bit 1 distinguishes the two DAP privilege encodings. */
  if ((requested.data[0] & 0xc0u) == 0xc0u && ((requested.data[0] ^ allowed.data[0]) & 1u))
    return TC_SCP_INVALID;
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_authorizations_check_memory(const TC_SCP11_authorizations* rules,
                                                   TC_SCP11_memory_kind kind,
                                                   const uint32_t* effective_grant)
{
  TC_bytes encoded;
  uint32_t ceiling = 0;
  if (rules == NULL || !scp11_span_valid(rules->system) ||
      (kind != TC_SCP11_MEMORY_VOLATILE && kind != TC_SCP11_MEMORY_NONVOLATILE))
    return TC_SCP_ARGUMENT;
  const TC_result result = scp11_find_unique_field(rules->system, (uint8_t)kind, &encoded);
  if (result == TC_RESULT_END)
    return TC_SCP_OK;
  if (result != TC_RESULT_OK || (encoded.length != 2 && encoded.length != 4) ||
      effective_grant == NULL)
    return TC_SCP_INVALID;
  for (size_t i = 0; i < encoded.length; ++i)
    ceiling = (ceiling << 8) | encoded.data[i];
  return *effective_grant <= ceiling ? TC_SCP_OK : TC_SCP_INVALID;
}

static int scp11_take_dgi(TC_bytes* data, TC_bytes* tag)
{
  size_t header = 3;
  size_t length;
  if (data->length < header)
    return 0;
  length = data->data[2];
  if (length == 0xff) {
    header = 5;
    if (data->length < header)
      return 0;
    length = ((size_t)data->data[3] << 8) | data->data[4];
  }
  if (length > data->length - header)
    return 0;
  *tag = (TC_bytes){data->data, 2};
  data->data += header + length;
  data->length -= header + length;
  return 1;
}

static int scp11_store_tag_allowed(TC_bytes allowed, TC_bytes tag, int dgi)
{
  int matched = 0;
  while (allowed.length != 0) {
    TC_bytes candidate;
    if (dgi) {
      if (allowed.length < 2)
        return 0;
      candidate = (TC_bytes){allowed.data, 2};
      allowed.data += 2;
      allowed.length -= 2;
    } else if (tc_tlv_take_iso_tag(&allowed, &candidate) != TC_TLV_OK) {
      return 0;
    }
    matched |= tag.length == candidate.length && memcmp(tag.data, candidate.data, tag.length) == 0;
  }
  return matched;
}

TC_SCP_result TC_SCP11_authorizations_store_data(const TC_SCP11_authorizations* rules,
                                                 TC_SCP11_store_data_format format, TC_bytes data)
{
  TC_bytes allowed;
  const int dgi = format == TC_SCP11_STORE_DATA_DGI;
  if (rules == NULL || !scp11_span_valid(data) || !scp11_span_valid(rules->system) ||
      (!dgi && format != TC_SCP11_STORE_DATA_TLV))
    return TC_SCP_ARGUMENT;
  if (scp11_find_unique_field(rules->system, dgi ? 0x8b : 0x8c, &allowed) != TC_RESULT_OK ||
      allowed.length == 0 || data.length == 0)
    return TC_SCP_INVALID;
  while (data.length != 0) {
    TC_bytes tag;
    if (dgi) {
      if (!scp11_take_dgi(&data, &tag))
        return TC_SCP_INVALID;
    } else {
      TC_TLV_element element;
      if (!scp11_take_tlv(&data, &element))
        return TC_SCP_INVALID;
      tag = (TC_bytes){element.encoded.data, element.header.tag_length};
    }
    if (!scp11_store_tag_allowed(allowed, tag, dgi))
      return TC_SCP_INVALID;
  }
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_auth_command_parse(TC_EC_curve curve, uint8_t key_version, TC_bytes input,
                                          TC_SCP11_auth_command* out)
{
  TC_SCP11_auth_command parsed = {0};
  TC_bytes fields;
  TC_bytes point = input;
  uint8_t header[5];
  const size_t width = tc_ec_scp11_coordinate_bytes(curve);
  size_t header_length;
  if (out == NULL || !scp11_span_valid(input) ||
      !scp11_disjoint(input, (TC_bytes){(const uint8_t*)out, sizeof *out}))
    return TC_SCP_ARGUMENT;
  if (width == 0)
    return TC_SCP_UNSUPPORTED;
  if (!scp11_take_field(&point, 0xa6, &fields))
    return TC_SCP_INVALID;
  parsed.crt = (TC_bytes){input.data, input.length - point.length};
  header_length = scp11_point_header(header, 1 + 2 * width);
  if (point.length != header_length + 1 + 2 * width ||
      memcmp(point.data, header, header_length) != 0 || point.data[header_length] != 0x04)
    return TC_SCP_INVALID;
  parsed.oce_ephemeral_public = (TC_bytes){point.data + header_length, 1 + 2 * width};

  TC_bytes value;
  if (!scp11_take_field(&fields, 0x90, &value) || value.length != 2 || value.data[0] != 0x11 ||
      (value.data[1] & 0xf8u))
    return TC_SCP_INVALID;
  const uint8_t wire_parameters = value.data[1];
  switch (wire_parameters & 3u) {
  case 0:
    parsed.parameters.variant = TC_SCP11_B;
    break;
  case 1:
    parsed.parameters.variant = TC_SCP11_A;
    break;
  case 3:
    parsed.parameters.variant = TC_SCP11_C;
    break;
  default:
    return TC_SCP_INVALID;
  }
  if (!scp11_take_field(&fields, 0x95, &value) || value.length != 1)
    return TC_SCP_INVALID;
  parsed.parameters.key_usage = value.data[0];
  if (!scp11_take_field(&fields, 0x80, &value) || value.length != 1 || value.data[0] != 0x88 ||
      !scp11_take_field(&fields, 0x81, &value) || value.length != 1)
    return TC_SCP_INVALID;
  parsed.parameters.key_length = value.data[0];
  parsed.parameters.key_version = key_version;

  if ((wire_parameters & 4u) &&
      (!scp11_take_field(&fields, 0x84, &parsed.parameters.host_id) ||
       parsed.parameters.host_id.length == 0 || parsed.parameters.host_id.length > 255))
    return TC_SCP_INVALID;
  if (fields.length != 0 &&
      (!scp11_take_field(&fields, 0x42, &parsed.parameters.ca_klcc_id) ||
       parsed.parameters.ca_klcc_id.length == 0 || parsed.parameters.ca_klcc_id.length > 255))
    return TC_SCP_INVALID;
  if (fields.length != 0 || !scp11_auth_parameters_valid(&parsed.parameters))
    return TC_SCP_INVALID;
  if (!tc_scp11_variant_enabled(parsed.parameters.variant) ||
      !TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, parsed.parameters.key_length))
    return TC_SCP_UNSUPPORTED;
  *out = parsed;
  return TC_SCP_OK;
}

TC_SCP_result TC_SCP11_auth_command_data(TC_EC_curve curve,
                                         const TC_SCP11_auth_parameters* parameters,
                                         TC_bytes oce_ephemeral_public, TC_buffer output,
                                         size_t* written, size_t* crt_length)
{
  const size_t width = tc_ec_scp11_coordinate_bytes(curve);
  uint8_t variant;
  uint8_t crt_header[4];
  uint8_t point_header[5];
  static const uint8_t optional_tags[] = {0x84, 0x42};
  uint8_t optional_headers[2][4];
  size_t optional_header_lengths[2] = {0};
  size_t crt_value_length = 13;
  size_t crt_header_length;
  size_t point_header_length;
  size_t total;
  uint8_t* next;
  size_t i;

  if (parameters == NULL || written == NULL || crt_length == NULL ||
      !scp11_span_valid(oce_ephemeral_public) ||
      !tc_internal_span_valid(output.data, output.capacity))
    return TC_SCP_ARGUMENT;

  const TC_bytes optional[] = {parameters->host_id, parameters->ca_klcc_id};
  const TC_bytes inputs[] = {{(const uint8_t*)parameters, sizeof *parameters},
                             oce_ephemeral_public,
                             optional[0],
                             optional[1]};
  const TC_bytes outputs[] = {{output.data, output.capacity},
                              {(const uint8_t*)written, sizeof *written},
                              {(const uint8_t*)crt_length, sizeof *crt_length}};
  if (!tc_internal_writes_disjoint(outputs, sizeof outputs / sizeof outputs[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_SCP_ARGUMENT;

  if (width == 0 || !tc_scp11_variant_enabled(parameters->variant))
    return TC_SCP_UNSUPPORTED;
  switch (parameters->variant) {
  case TC_SCP11_A:
    variant = 1;
    break;
  case TC_SCP11_B:
    variant = 0;
    break;
  case TC_SCP11_C:
    variant = 3;
    break;
  default:
    return TC_SCP_UNSUPPORTED;
  }
  if (!scp11_auth_parameters_valid(parameters) || oce_ephemeral_public.length != 1 + 2 * width ||
      oce_ephemeral_public.data[0] != 0x04)
    return TC_SCP_INVALID;
  if (!TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, parameters->key_length))
    return TC_SCP_UNSUPPORTED;
  if (optional[0].length != 0)
    variant |= 0x04;

  for (i = 0; i < 2; ++i) {
    if (optional[i].length > 255)
      return TC_SCP_LIMIT;
    if (optional[i].length == 0)
      continue;
    optional_header_lengths[i] =
        (size_t)(tc_tlv_header_write(optional_headers[i], &optional_tags[i], 1,
                                     optional[i].length) -
                 optional_headers[i]);
    crt_value_length += optional_header_lengths[i] + optional[i].length;
  }
  crt_header_length =
      (size_t)(tc_tlv_header_write(crt_header, (const uint8_t[]){0xa6}, 1, crt_value_length) -
               crt_header);
  point_header_length = scp11_point_header(point_header, oce_ephemeral_public.length);
  total = crt_header_length + crt_value_length + point_header_length + oce_ephemeral_public.length;
  if (output.data == NULL) {
    *written = total;
    *crt_length = crt_header_length + crt_value_length;
    return TC_SCP_OK;
  }
  if (output.capacity < total)
    return TC_SCP_LIMIT;

  const uint8_t fields[] = {0x90,
                            2,
                            0x11,
                            variant,
                            0x95,
                            1,
                            parameters->key_usage,
                            0x80,
                            1,
                            0x88,
                            0x81,
                            1,
                            parameters->key_length};
  memcpy(output.data, crt_header, crt_header_length);
  next = output.data + crt_header_length;
  memcpy(next, fields, sizeof fields);
  next += sizeof fields;
  for (i = 0; i < 2; ++i) {
    if (optional[i].length == 0)
      continue;
    memcpy(next, optional_headers[i], optional_header_lengths[i]);
    next += optional_header_lengths[i];
    memcpy(next, optional[i].data, optional[i].length);
    next += optional[i].length;
  }
  memcpy(next, point_header, point_header_length);
  memcpy(next + point_header_length, oce_ephemeral_public.data, oce_ephemeral_public.length);
  *crt_length = crt_header_length + crt_value_length;
  *written = total;
  return TC_SCP_OK;
}

static int scp11_key_buffers_valid(const TC_SCP11_session_keys* keys,
                                   const TC_SCP11_session_keys* owner)
{
  const TC_buffer buffers[5] = {keys->receipt, keys->encryption, keys->command_mac,
                                keys->response_mac, keys->data_encryption};
  size_t i;
  size_t j;
  if (keys->key_length != 16 && keys->key_length != 24 && keys->key_length != 32)
    return 0;
  for (i = 0; i < 5; ++i) {
    if (buffers[i].capacity != keys->key_length ||
        !tc_internal_span_valid(buffers[i].data, buffers[i].capacity) ||
        !scp11_disjoint((TC_bytes){buffers[i].data, buffers[i].capacity},
                        (TC_bytes){(const uint8_t*)owner, sizeof *owner}))
      return 0;
    for (j = i + 1; j < 5; ++j)
      if (!tc_internal_ranges_disjoint(buffers[i].data, buffers[i].capacity, buffers[j].data,
                                       buffers[j].capacity))
        return 0;
  }
  return 1;
}

TC_SCP_result TC_SCP11_session_keys_init(TC_SCP11_session_keys* keys, TC_buffer receipt,
                                         TC_buffer encryption, TC_buffer command_mac,
                                         TC_buffer response_mac, TC_buffer data_encryption)
{
  TC_SCP11_session_keys candidate;
  if (keys == NULL)
    return TC_SCP_ARGUMENT;
  candidate.receipt = receipt;
  candidate.encryption = encryption;
  candidate.command_mac = command_mac;
  candidate.response_mac = response_mac;
  candidate.data_encryption = data_encryption;
  candidate.key_length = receipt.capacity;
  if (!scp11_key_buffers_valid(&candidate, keys))
    return TC_SCP_ARGUMENT;
  if (!TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, candidate.key_length))
    return TC_SCP_UNSUPPORTED;
  *keys = candidate;
  TC_secure_zero(keys->receipt.data, keys->receipt.capacity);
  TC_secure_zero(keys->encryption.data, keys->encryption.capacity);
  TC_secure_zero(keys->command_mac.data, keys->command_mac.capacity);
  TC_secure_zero(keys->response_mac.data, keys->response_mac.capacity);
  TC_secure_zero(keys->data_encryption.data, keys->data_encryption.capacity);
  return TC_SCP_OK;
}

void TC_SCP11_session_keys_clear(TC_SCP11_session_keys* keys)
{
  if (keys == NULL)
    return;
  if (scp11_key_buffers_valid(keys, keys)) {
    TC_secure_zero(keys->receipt.data, keys->receipt.capacity);
    TC_secure_zero(keys->encryption.data, keys->encryption.capacity);
    TC_secure_zero(keys->command_mac.data, keys->command_mac.capacity);
    TC_secure_zero(keys->response_mac.data, keys->response_mac.capacity);
    TC_secure_zero(keys->data_encryption.data, keys->data_encryption.capacity);
  }
}

static TC_SCP_result scp11_derive_key_data(TC_bytes shared_secret, TC_bytes shared_info,
                                           TC_SCP11_session_keys* keys)
{
  const TC_buffer outputs[] = {keys->receipt, keys->encryption, keys->command_mac,
                               keys->response_mac, keys->data_encryption};
  if (scp11_x963_write(shared_secret, shared_info, outputs, sizeof outputs / sizeof outputs[0]) ==
      TC_OK)
    return TC_SCP_OK;
  TC_SCP11_session_keys_clear(keys);
  return TC_SCP_ERROR;
}

static int scp11_derivation_buffers_disjoint(const TC_SCP11_session_keys* keys,
                                             TC_EC_workspace* workspace, TC_work_budget* work,
                                             TC_buffer scratch, const TC_bytes* inputs,
                                             size_t input_count)
{
  const TC_bytes writable[] = {
      {(const uint8_t*)keys, sizeof *keys},
      {(const uint8_t*)workspace, sizeof *workspace},
      {(const uint8_t*)work, sizeof *work},
      {scratch.data, scratch.capacity},
      {keys->receipt.data, keys->key_length},
      {keys->encryption.data, keys->key_length},
      {keys->command_mac.data, keys->key_length},
      {keys->response_mac.data, keys->key_length},
      {keys->data_encryption.data, keys->key_length},
  };
  return tc_internal_writes_disjoint(writable, sizeof writable / sizeof writable[0], inputs,
                                     input_count);
}

TC_SCP_result TC_SCP11_session_keys_derive(const TC_SCP11_key_agreement_request* request,
                                           TC_SCP11_session_keys* keys, TC_EC_workspace* workspace,
                                           TC_work_budget* work, TC_buffer scratch)
{
  if (request == NULL)
    return TC_SCP_ARGUMENT;
  TC_bytes first_private;
  TC_bytes second_private;
  TC_bytes first_public;
  TC_bytes second_public;
  size_t width = tc_ec_scp11_coordinate_bytes(request->curve);
  TC_EC_result ec_result;

  if (keys == NULL || workspace == NULL || work == NULL || !scp11_key_buffers_valid(keys, keys) ||
      !scp11_span_valid(request->local_static_private) ||
      !scp11_span_valid(request->local_ephemeral_private) ||
      !scp11_span_valid(request->peer_static_public) ||
      !scp11_span_valid(request->peer_ephemeral_public) ||
      !scp11_span_valid(request->shared_info) ||
      !tc_internal_span_valid(scratch.data, scratch.capacity))
    return TC_SCP_ARGUMENT;
  if (!tc_scp11_variant_enabled(request->variant))
    return TC_SCP_UNSUPPORTED;
  if (request->role != TC_SCP_ROLE_HOST && request->role != TC_SCP_ROLE_CARD)
    return TC_SCP_ARGUMENT;
  if (!tc_scp11_role_enabled(request->role) ||
      !TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, keys->key_length) || width == 0)
    return TC_SCP_UNSUPPORTED;
  if (scratch.capacity < 2 * width)
    return TC_SCP_LIMIT;
  if (!scp11_derivation_buffers_disjoint(keys, workspace, work, scratch,
                                         (TC_bytes[]){request->local_static_private,
                                                      request->local_ephemeral_private,
                                                      request->peer_static_public,
                                                      request->peer_ephemeral_public,
                                                      request->shared_info,
                                                      {(const uint8_t*)request, sizeof *request}},
                                         6))
    return TC_SCP_ARGUMENT;

  first_private = request->local_ephemeral_private;
  first_public = request->peer_ephemeral_public;
  second_private = request->local_static_private;
  second_public = request->peer_static_public;
  if (request->variant == TC_SCP11_B) {
    if (request->role == TC_SCP_ROLE_HOST) {
      second_private = request->local_ephemeral_private;
    } else {
      second_public = request->peer_ephemeral_public;
    }
  } else if (request->variant == TC_SCP11_C) {
    if (request->role == TC_SCP_ROLE_HOST) {
      first_public = request->peer_static_public;
    } else {
      first_private = request->local_static_private;
    }
  }

  ec_result = TC_ECDH(request->curve, first_private, first_public, (TC_buffer){scratch.data, width},
                      workspace, work);
  if (ec_result != TC_EC_OK)
    goto fail;
  ec_result = TC_ECDH(request->curve, second_private, second_public,
                      (TC_buffer){scratch.data + width, width}, workspace, work);
  if (ec_result != TC_EC_OK)
    goto fail;
  if (scp11_derive_key_data((TC_bytes){scratch.data, 2 * width}, request->shared_info, keys) !=
      TC_SCP_OK) {
    TC_secure_zero(scratch.data, scratch.capacity);
    return TC_SCP_ERROR;
  }
  TC_secure_zero(scratch.data, scratch.capacity);
  return TC_SCP_OK;

fail:
  TC_secure_zero(scratch.data, scratch.capacity);
  TC_SCP11_session_keys_clear(keys);
  if (ec_result == TC_EC_LIMIT)
    return TC_SCP_LIMIT;
  if (ec_result == TC_EC_UNSUPPORTED)
    return TC_SCP_UNSUPPORTED;
  if (ec_result == TC_EC_ARGUMENT)
    return TC_SCP_ARGUMENT;
  return TC_SCP_INVALID;
}

static TC_status scp11_cmac_public_key(TC_AES_dynamic_CMAC* cmac, TC_bytes public_key)
{
  uint8_t header[5];
  size_t header_length;
  if (public_key.length > 0xffu)
    return TC_ERROR;
  header_length = scp11_point_header(header, public_key.length);
  if (TC_AES_dynamic_CMAC_update(cmac, (TC_bytes){header, header_length}) != TC_OK)
    return TC_ERROR;
  return TC_AES_dynamic_CMAC_update(cmac, public_key);
}

TC_SCP_result TC_SCP11_receipt(TC_bytes receipt_key, TC_bytes crt_tlv,
                               TC_bytes oce_ephemeral_public, TC_bytes sd_public, TC_buffer receipt)
{
  TC_AES_dynamic_CMAC cmac;
  uint8_t tag[TC_AES_BLOCKLEN];
  TC_status status;
  if (!scp11_span_valid(receipt_key) || !scp11_span_valid(crt_tlv) ||
      !scp11_span_valid(oce_ephemeral_public) || !scp11_span_valid(sd_public))
    return TC_SCP_ARGUMENT;
  const TC_SCP_result checked = tc_scp_output_check(receipt, sizeof tag);
  if (checked != TC_SCP_OK)
    return checked;
  if ((receipt_key.length != 16 && receipt_key.length != 24 && receipt_key.length != 32) ||
      crt_tlv.length < 2 || crt_tlv.data[0] != 0xa6 || oce_ephemeral_public.length < 2 ||
      sd_public.length != oce_ephemeral_public.length || oce_ephemeral_public.data[0] != 0x04 ||
      sd_public.data[0] != 0x04)
    return TC_SCP_INVALID;
  if (!TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, receipt_key.length))
    return TC_SCP_UNSUPPORTED;
  if (!tc_internal_ranges_disjoint(receipt.data, sizeof tag, receipt_key.data,
                                   receipt_key.length) ||
      !tc_internal_ranges_disjoint(receipt.data, sizeof tag, crt_tlv.data, crt_tlv.length) ||
      !tc_internal_ranges_disjoint(receipt.data, sizeof tag, oce_ephemeral_public.data,
                                   oce_ephemeral_public.length) ||
      !tc_internal_ranges_disjoint(receipt.data, sizeof tag, sd_public.data, sd_public.length))
    return TC_SCP_ARGUMENT;

  status = TC_AES_dynamic_CMAC_init(&cmac, receipt_key);
  if (status == TC_OK)
    status = TC_AES_dynamic_CMAC_update(&cmac, crt_tlv);
  if (status == TC_OK)
    status = scp11_cmac_public_key(&cmac, oce_ephemeral_public);
  if (status == TC_OK)
    status = scp11_cmac_public_key(&cmac, sd_public);
  if (status == TC_OK)
    status = TC_AES_dynamic_CMAC_final(&cmac, (TC_buffer){tag, sizeof tag});
  else
    TC_AES_dynamic_CMAC_clear(&cmac);
  if (status == TC_OK)
    memcpy(receipt.data, tag, sizeof tag);
  else
    TC_secure_zero(receipt.data, sizeof tag);
  TC_secure_zero(tag, sizeof tag);
  return status == TC_OK ? TC_SCP_OK : TC_SCP_ERROR;
}

TC_SCP_result TC_SCP11_receipt_verify(TC_bytes receipt_key, TC_bytes crt_tlv,
                                      TC_bytes oce_ephemeral_public, TC_bytes sd_public,
                                      TC_bytes receipt)
{
  uint8_t expected[TC_AES_BLOCKLEN];
  TC_SCP_result result;
  if (receipt.length != sizeof expected || !scp11_span_valid(receipt))
    return TC_SCP_ARGUMENT;
  result = TC_SCP11_receipt(receipt_key, crt_tlv, oce_ephemeral_public, sd_public,
                            (TC_buffer){expected, sizeof expected});
  if (result != TC_SCP_OK) {
    TC_secure_zero(expected, sizeof expected);
    return result;
  }
  return tc_internal_verify_tag(TC_OK, expected, sizeof expected, receipt.data, receipt.length);
}

#if TC_SCP11_ENABLE_HOST
TC_SCP_result TC_SCP11_host_confirm(const TC_SCP11_configuration* configuration,
                                    const TC_SCP11_host_confirm_request* request,
                                    TC_SCP11_session_keys* keys, TC_EC_workspace* workspace,
                                    TC_work_budget* work, TC_buffer scratch,
                                    TC_bytes* verified_receipt)
{
  if (configuration == NULL || request == NULL)
    return TC_SCP_ARGUMENT;
  TC_SCP11_auth_command sent;
  TC_SCP11_auth_response received;
  TC_SCP_result result;
  const size_t secret_length = 2 * tc_ec_scp11_coordinate_bytes(configuration->curve);
  size_t info_length;
  const TC_bytes inputs[] = {
      {(const uint8_t*)configuration, sizeof *configuration},
      {(const uint8_t*)request, sizeof *request},
      request->command,
      request->response,
      request->trusted_sd_public,
      request->local_static_private,
      request->local_ephemeral_private,
      configuration->sin_or_group,
      configuration->sdin,
      {(const uint8_t*)verified_receipt, verified_receipt ? sizeof *verified_receipt : 0}};
  const size_t count = sizeof inputs / sizeof inputs[0];

  if (keys == NULL || workspace == NULL || work == NULL || !scp11_key_buffers_valid(keys, keys) ||
      !tc_internal_span_valid(scratch.data, scratch.capacity) ||
      !scp11_derivation_buffers_disjoint(keys, workspace, work, scratch, inputs, count))
    return TC_SCP_ARGUMENT;
  if (verified_receipt)
    for (size_t i = 0; i + 1 < count; ++i)
      if (!scp11_disjoint(inputs[count - 1], inputs[i]))
        return TC_SCP_ARGUMENT;
  TC_SCP11_session_keys_clear(keys);
  if (secret_length == 0)
    return TC_SCP_UNSUPPORTED;
  if (scratch.capacity < secret_length + TC_SCP11_SHARED_INFO_PREFIX_BYTES)
    return TC_SCP_LIMIT;

  result = TC_SCP11_auth_command_parse(configuration->curve, configuration->key_version,
                                       request->command, &sent);
  if (result != TC_SCP_OK)
    return result;
  result = TC_SCP11_auth_response_parse(configuration->curve, request->response, &received);
  if (result != TC_SCP_OK)
    return result;
  if (keys->key_length != sent.parameters.key_length ||
      request->trusted_sd_public.length != received.sd_public.length ||
      request->trusted_sd_public.data[0] != 0x04)
    return TC_SCP_INVALID;
  if (sent.parameters.variant == TC_SCP11_C &&
      memcmp(request->trusted_sd_public.data, received.sd_public.data,
             request->trusted_sd_public.length) != 0)
    return TC_SCP_INVALID;

  uint8_t* info = scratch.data + secret_length;
  result = TC_SCP11_shared_info_encode(
      &sent.parameters, configuration->sin_or_group, configuration->sdin,
      (TC_buffer){info, scratch.capacity - secret_length}, &info_length);
  if (result != TC_SCP_OK)
    return result;
  result = TC_SCP11_session_keys_derive(
      &(TC_SCP11_key_agreement_request){.variant = sent.parameters.variant,
                                        .role = TC_SCP_ROLE_HOST,
                                        .curve = configuration->curve,
                                        .local_static_private = request->local_static_private,
                                        .local_ephemeral_private = request->local_ephemeral_private,
                                        .peer_static_public = request->trusted_sd_public,
                                        .peer_ephemeral_public = received.sd_public,
                                        .shared_info = (TC_bytes){info, info_length}},
      keys, workspace, work, (TC_buffer){scratch.data, secret_length});
  if (result == TC_SCP_OK) {
    result =
        TC_SCP11_receipt_verify((TC_bytes){keys->receipt.data, keys->key_length}, sent.crt,
                                sent.oce_ephemeral_public, received.sd_public, received.receipt);
  }
  TC_secure_zero(scratch.data, scratch.capacity);
  if (result == TC_SCP_OK) {
    if (verified_receipt)
      *verified_receipt = received.receipt;
    TC_secure_zero(keys->receipt.data, keys->key_length);
  } else
    TC_SCP11_session_keys_clear(keys);
  return result;
}
#endif

#if TC_SCP11_ENABLE_CARD
TC_SCP_result TC_SCP11_card_reply(const TC_SCP11_configuration* configuration,
                                  const TC_SCP11_card_reply_request* request,
                                  TC_SCP11_session_keys* keys, TC_EC_workspace* workspace,
                                  TC_work_budget* work, TC_buffer scratch,
                                  TC_SCP11_card_response* response)
{
  if (configuration == NULL || request == NULL || response == NULL)
    return TC_SCP_ARGUMENT;
  TC_SCP11_auth_command received;
  TC_SCP_result result;
  const size_t secret_length = 2 * tc_ec_scp11_coordinate_bytes(configuration->curve);
  size_t info_length;
  const TC_buffer output = response->output;
  const TC_bytes wire = {output.data, output.capacity};
  const TC_bytes descriptor = {(const uint8_t*)response, sizeof *response};
  const TC_bytes inputs[] = {{(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)request, sizeof *request},
                             request->command,
                             request->peer_static_public,
                             request->local_static_private,
                             request->local_ephemeral_private,
                             request->local_public,
                             configuration->sin_or_group,
                             configuration->sdin,
                             wire,
                             descriptor};
  if (keys == NULL || workspace == NULL || work == NULL || !scp11_key_buffers_valid(keys, keys) ||
      !tc_internal_span_valid(scratch.data, scratch.capacity) ||
      !scp11_derivation_buffers_disjoint(keys, workspace, work, scratch, inputs,
                                         sizeof inputs / sizeof inputs[0]) ||
      !scp11_disjoint(wire, descriptor))
    return TC_SCP_ARGUMENT;
  for (size_t i = 0; i < sizeof inputs / sizeof inputs[0] - 2; ++i)
    if (!scp11_disjoint(wire, inputs[i]) || !scp11_disjoint(descriptor, inputs[i]))
      return TC_SCP_ARGUMENT;

  TC_SCP11_session_keys_clear(keys);
  if (secret_length == 0)
    return TC_SCP_UNSUPPORTED;
  if (scratch.capacity < secret_length + TC_SCP11_SHARED_INFO_PREFIX_BYTES)
    return TC_SCP_LIMIT;
  if (request->local_public.length != secret_length + 1 || request->local_public.data[0] != 0x04)
    return TC_SCP_INVALID;
  const size_t response_length = TC_SCP11_auth_response_size(configuration->curve);
  if (output.capacity < response_length)
    return TC_SCP_LIMIT;
  result = TC_SCP11_auth_command_parse(configuration->curve, configuration->key_version,
                                       request->command, &received);
  if (result != TC_SCP_OK)
    return result;
  if (keys->key_length != received.parameters.key_length)
    return TC_SCP_INVALID;

  uint8_t* info = scratch.data + secret_length;
  result = TC_SCP11_shared_info_encode(
      &received.parameters, configuration->sin_or_group, configuration->sdin,
      (TC_buffer){info, scratch.capacity - secret_length}, &info_length);
  if (result != TC_SCP_OK)
    return result;
  result = TC_SCP11_session_keys_derive(
      &(TC_SCP11_key_agreement_request){.variant = received.parameters.variant,
                                        .role = TC_SCP_ROLE_CARD,
                                        .curve = configuration->curve,
                                        .local_static_private = request->local_static_private,
                                        .local_ephemeral_private = request->local_ephemeral_private,
                                        .peer_static_public = request->peer_static_public,
                                        .peer_ephemeral_public = received.oce_ephemeral_public,
                                        .shared_info = (TC_bytes){info, info_length}},
      keys, workspace, work, (TC_buffer){scratch.data, secret_length});
  uint8_t receipt[TC_AES_BLOCKLEN];
  if (result == TC_SCP_OK)
    result = TC_SCP11_receipt((TC_bytes){keys->receipt.data, keys->key_length}, received.crt,
                              received.oce_ephemeral_public, request->local_public,
                              (TC_buffer){receipt, sizeof receipt});
  size_t written = 0;
  TC_bytes encoded_receipt = {NULL, 0};
  if (result == TC_SCP_OK)
    result = scp11_auth_response_encode(configuration->curve, request->local_public,
                                        (TC_bytes){receipt, sizeof receipt}, output, &written,
                                        &encoded_receipt);
  TC_secure_zero(receipt, sizeof receipt);
  TC_secure_zero(scratch.data, scratch.capacity);
  if (result == TC_SCP_OK) {
    response->encoded = (TC_bytes){output.data, written};
    response->receipt = encoded_receipt;
    TC_secure_zero(keys->receipt.data, keys->key_length);
  } else
    TC_SCP11_session_keys_clear(keys);
  return result;
}
#endif
#endif
