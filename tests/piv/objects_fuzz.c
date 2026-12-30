/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* libFuzzer harness for the PIV and TWIC object readers: CMS SignedData and
 * SignerInfo, CBEFF biometrics, printed information and card identifiers. */
#include <stdlib.h>
#include <tiny_crypto/cms.h>
#include <tiny_crypto/piv_biometric.h>
#include <tiny_crypto/piv_card.h>
#include <tiny_crypto/piv_cbeff.h>
#include <tiny_crypto/piv_printed.h>
#include <tiny_crypto/twic_uuid.h>

enum { FRAMES = 16, WORK_LIMIT = 100000, MAX_INPUT = 40960 };

static const TC_TLV_limits limits = {MAX_INPUT, MAX_INPUT, 1024, FRAMES};

static void check_borrowed_span(TC_bytes input, TC_bytes span)
{
  uintptr_t start = (uintptr_t)input.data, borrowed = (uintptr_t)span.data;
  if (span.length && (!span.data || borrowed < start || borrowed - start > input.length ||
                      span.length > input.length - (size_t)(borrowed - start)))
    abort();
}

static void fuzz_cms(TC_bytes input, uint8_t selector)
{
  TC_TLV_frame storage[FRAMES];
  const TC_TLV_frames frames = {storage, FRAMES};
  TC_CMS_verification_policy policy = {0};
  policy.envelope = selector & 1 ? TC_CMS_ENVELOPE_BER : TC_CMS_ENVELOPE_DER;
  policy.attributes = selector & 2 ? TC_CMS_ATTRIBUTES_BER_DEFINITE_ORDER : TC_CMS_ATTRIBUTES_DER;
  TC_CMS_signed_data message;
  size_t work = WORK_LIMIT;
  if (TC_CMS_signed_data_read(input, &policy, &limits, frames, &work, &message) == TC_TLV_OK) {
    check_borrowed_span(input, message.content);
    check_borrowed_span(input, message.certificates);
    check_borrowed_span(input, message.signers);
    TC_TLV_reader signers;
    if (TC_CMS_signers_init(message.signers, &policy, &limits, frames, &work, &signers) ==
        TC_TLV_OK) {
      TC_CMS_signer_info signer;
      while (TC_CMS_signer_next(&signers, frames, &work, &signer) == TC_TLV_OK)
        ;
    }
  }
  TC_CMS_signer_info signer;
  work = WORK_LIMIT;
  (void)TC_CMS_signer_info_read(input, &policy, &limits, frames, &work, &signer);
}

static void fuzz_biometric(TC_bytes input)
{
  TC_PIV_CBEFF cbeff;
  TC_PIV_CBEFF_metadata metadata;
  TC_PIV_fingerprint_record fingerprint;
  TC_PIV_face_record face;
  (void)TC_PIV_CBEFF_read(input, &cbeff);
  if (TC_PIV_CBEFF_metadata_read(input, &metadata) == TC_TLV_OK)
    (void)TC_PIV_CBEFF_format_identify(&metadata);
  (void)TC_PIV_fingerprint_read(input, &fingerprint);
  for (int profile = TC_PIV_FACE_PROFILE_PIV; profile <= TC_PIV_FACE_PROFILE_TWIC; ++profile) {
    if (TC_PIV_face_read(input, (TC_PIV_face_profile)profile, &face) != TC_TLV_OK)
      continue;
    TC_PIV_face_image image;
    for (size_t i = 0; i < face.image_count; ++i)
      if (TC_PIV_face_image_read(&face, i, &image) != TC_TLV_OK)
        break;
  }
}

static void fuzz_printed(TC_bytes input)
{
  for (int encoding = TC_PIV_PRINTED_CONTENTS; encoding <= TC_PIV_PRINTED_CONTAINER; ++encoding)
    for (int profile = TC_PIV_PRINTED_PROFILE_PIV; profile <= TC_PIV_PRINTED_PROFILE_TWIC;
         ++profile) {
      TC_PIV_printed printed;
      (void)TC_PIV_printed_read(input, (TC_PIV_printed_encoding)encoding,
                                (TC_PIV_printed_profile)profile, &printed);
    }
}

static void fuzz_identifiers(TC_bytes input)
{
  TC_TLV_frame storage[FRAMES];
  const TC_TLV_frames frames = {storage, FRAMES};
  static const TC_PIV_card_profile profiles[] = {TC_PIV_CARD, TC_TWIC_LEGACY_CARD,
                                                 TC_TWIC_NEXGEN_CARD};
  for (size_t i = 0; i < sizeof profiles / sizeof *profiles; ++i) {
    TC_PIV_card_identifiers identifiers;
    size_t work = WORK_LIMIT;
    (void)TC_PIV_card_identifiers_read(input, profiles[i], &limits, frames, &work, &identifiers);
    work = WORK_LIMIT;
    (void)TC_TWIC_card_identifiers_read(input, profiles[i], &limits, frames, &work, &identifiers);
  }
  uint64_t number;
  (void)TC_TWIC_uuid_read(input, &number);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t length);
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t length)
{
  if (!length || length > MAX_INPUT)
    return 0;
  /* The first byte selects a reader family, so seeds stay raw objects. */
  const TC_bytes input = {data + 1, length - 1};
  switch (data[0] & 3) {
  case 0:
    fuzz_cms(input, data[0] >> 2);
    break;
  case 1:
    fuzz_biometric(input);
    break;
  case 2:
    fuzz_printed(input);
    break;
  default:
    fuzz_identifiers(input);
    break;
  }
  return 0;
}
