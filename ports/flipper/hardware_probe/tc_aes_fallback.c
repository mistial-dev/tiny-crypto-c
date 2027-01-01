/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <furi.h>
#include <storage/storage.h>
#include <tiny_crypto/aes.h>
#include <tiny_crypto/crypto_hal.h>
#include <stdio.h>
#include <string.h>

#if TC_AES_KEY_BITS == 192
static const uint8_t key[24] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
static const uint8_t expected[16] = {0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0,
                                     0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91};
#elif TC_AES_KEY_BITS == 256
static const uint8_t key[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                                0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t expected[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                     0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};
#else
#error "Build this probe for AES-192 or AES-256"
#endif

static const uint8_t plaintext[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                      0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

int32_t tc_aes_fallback_app(void* context)
{
  (void)context;
  uint8_t block[16];
  memcpy(block, plaintext, sizeof block);
  bool direct = TC_crypto_hal_aes_encrypt_block(key, sizeof key, block) == TC_RESULT_UNSUPPORTED &&
                memcmp(block, plaintext, sizeof block) == 0;
  struct TC_AES_key_ctx aes;
  bool public_api = TC_AES_key_init(&aes, (TC_bytes){key, sizeof key}) == TC_OK &&
                    TC_AES_ECB_encrypt(&aes, (TC_buffer){block, sizeof block}) == TC_OK &&
                    memcmp(block, expected, sizeof block) == 0;
  TC_AES_key_ctx_clear(&aes);
  char report[100];
  int length = snprintf(report, sizeof report,
                        "key_bits=%u\ndirect_unsupported=%u\n"
                        "public_ecb=%u\n",
                        TC_AES_KEY_BITS, direct, public_api);
  Storage* storage = furi_record_open(RECORD_STORAGE);
  File* file = storage_file_alloc(storage);
  bool written =
      length > 0 && (size_t)length < sizeof report &&
      storage_file_open(file, APP_DATA_PATH("result.txt"), FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
      storage_file_write(file, report, (size_t)length) == (size_t)length;
  storage_file_close(file);
  storage_file_free(file);
  furi_record_close(RECORD_STORAGE);
  TC_secure_zero(block, sizeof block);
  FURI_LOG_I("TC_AES_FALLBACK", "bits=%u direct=%u public=%u write=%u", TC_AES_KEY_BITS, direct,
             public_api, written);
  return direct && public_api && written ? 0 : 1;
}
