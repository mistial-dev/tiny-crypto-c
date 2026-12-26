/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Signed message verdicts for tests/x509/imported_corpus.py:
 *   ocsp <response> <certificate> <issuer> <YYYYMMDDhhmmss> <max age seconds> <path flags>
 *   cms <SignedData> <signer certificate>
 * The files are DER, or BER for CMS. One line holds the verdict. */
#include "../../examples/cms_reader.h"
#include "ocsp_fixture.h"
#include <stdlib.h>

enum { FILE_CAPACITY = 16384, WORK = 20000000 };

static ocsp_fixture fixture;

static int load(const char* path, uint8_t* out, TC_bytes* bytes)
{
  FILE* file = fopen(path, "rb");
  size_t length;
  int complete;
  if (!file)
    return 0;
  length = fread(out, 1, FILE_CAPACITY, file);
  complete = !ferror(file) && feof(file);
  fclose(file);
  *bytes = (TC_bytes){out, length};
  return complete;
}

static const char* failure(TC_TLV_result result)
{
  switch (result) {
  case TC_TLV_INVALID:
    return "invalid";
  case TC_TLV_UNSUPPORTED:
    return "unsupported";
  case TC_TLV_LIMIT:
    return "limit";
  default:
    return "error";
  }
}

static int evaluation_time(const char* text, TC_X509_time* at)
{
  unsigned year, month, day, hour, minute, second;
  if (sscanf(text, "%4u%2u%2u%2u%2u%2u", &year, &month, &day, &hour, &minute, &second) != 6)
    return 0;
  *at = (TC_X509_time){(uint16_t)year, (uint8_t)month,  (uint8_t)day,
                       (uint8_t)hour,  (uint8_t)minute, (uint8_t)second};
  return 1;
}

static const char* ocsp(TC_bytes response, TC_bytes certificate, TC_bytes issuer_bytes,
                        TC_X509_time at, uint32_t max_age, unsigned path_flags)
{
  TC_X509_certificate issuer;
  TC_X509_ocsp_report report;
  TC_X509_trust_anchor anchor;
  TC_X509_ocsp_verify_request request;
  size_t work = WORK;
  TC_TLV_result result = TC_X509_read(issuer_bytes, &fixture.limits, &fixture.parser, &issuer);
  if (result != TC_TLV_OK)
    return failure(result);
  anchor = (TC_X509_trust_anchor){issuer.subject, issuer.public_key};
  request = ocsp_request(&fixture, response, certificate, &anchor, at);
  request.time.max_age_seconds = max_age;
  request.path_flags = path_flags;
  result = TC_X509_ocsp_response_verify(&request, &fixture.workspace, &work, &report);
  if (result != TC_TLV_OK)
    return failure(result);
  switch (report.status) {
  case TC_X509_REVOCATION_GOOD:
    return "good";
  case TC_X509_REVOCATION_REVOKED:
    return "revoked";
  case TC_X509_REVOCATION_UNKNOWN:
    return "unknown";
  default:
    return "error";
  }
}

/* The message carries its content, and it has one signer. */
static const char* cms(TC_bytes message, TC_bytes signer_certificate)
{
  static ExampleCMSWorkspace parsing;
  static ExampleCMSVerifyWorkspace verifying;
  TC_X509_certificate certificate;
  TC_CMS_signed_data signed_data = {0};
  TC_CMS_signer_info signer = {0};
  TC_TLV_reader signers;
  const TC_CMS_verification_policy policy = {.envelope = TC_CMS_ENVELOPE_BER};
  const TC_TLV_frames frames = {fixture.frames, OCSP_FRAME_CAPACITY};
  size_t work = WORK;
  TC_TLV_result result =
      TC_X509_read(signer_certificate, &fixture.limits, &fixture.parser, &certificate);
  if (result == TC_TLV_OK)
    result = example_read_cms(message, WORK, &parsing, &signed_data);
  if (result == TC_TLV_OK)
    result =
        TC_CMS_signers_init(signed_data.signers, &policy, &fixture.limits, frames, &work, &signers);
  if (result == TC_TLV_OK)
    result = TC_CMS_signer_next(&signers, frames, &work, &signer);
  if (result != TC_TLV_OK)
    return failure(result);
  switch (example_verify_cms_content(&signer, signed_data.content_type, signed_data.content,
                                     TC_CMS_CONTENT_BER_OCTETS, &certificate.public_key,
                                     &fixture.signatures, signer_certificate, WORK, &verifying)) {
  case TC_X509_SIGNATURE_VALID:
    return "good";
  case TC_X509_SIGNATURE_INVALID:
    return "invalid";
  case TC_X509_SIGNATURE_UNSUPPORTED:
    return "unsupported";
  case TC_X509_SIGNATURE_LIMIT:
    return "limit";
  default:
    return "error";
  }
}

int main(int argc, char** argv)
{
  static uint8_t bytes[3][FILE_CAPACITY];
  TC_bytes first, second, third;
  TC_X509_time at;
  if (argc < 4 || !load(argv[2], bytes[0], &first) || !load(argv[3], bytes[1], &second))
    return 2;
  ocsp_fixture_init(&fixture);
  fixture.limits.max_input = fixture.limits.max_value = FILE_CAPACITY;
  fixture.limits.max_elements = 1024;
  if (argc == 8 && !strcmp(argv[1], "ocsp") && load(argv[4], bytes[2], &third) &&
      evaluation_time(argv[5], &at))
    puts(ocsp(first, second, third, at, (uint32_t)strtoul(argv[6], NULL, 10),
              (unsigned)strtoul(argv[7], NULL, 10)));
  else if (argc == 4 && !strcmp(argv[1], "cms"))
    puts(cms(first, second));
  else
    return 2;
  return 0;
}
