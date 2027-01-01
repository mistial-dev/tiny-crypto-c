/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <furi.h>
#include <storage/storage.h>
#include <tiny_crypto/aes.h>
#include <tiny_crypto/crypto_hal.h>
#include <stdio.h>
#include <string.h>

#if TC_AES_KEY_BITS != 128 || !TC_AES_HARDWARE_BLOCK || TC_AES_HARDWARE_CBC_ENCRYPT ||             \
    TC_AES_HARDWARE_CBC_MAC || TC_ENABLE_DES || TC_ENABLE_SHA256
#error "This probe requires AES-128 block hardware and software CMAC only"
#endif

static const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t message[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                    0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
static const uint8_t expected_ecb[16] = {0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
                                         0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97};
static const uint8_t expected_cmac[16] = {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                                          0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c};

int32_t tc_aes_minimal_app(void* context)
{
  (void)context;
  uint8_t block[16], tag[16];
  memcpy(block, message, sizeof block);
  bool direct = TC_crypto_hal_aes_encrypt_block(key, sizeof key, block) == TC_OK &&
                memcmp(block, expected_ecb, sizeof block) == 0;
  struct TC_AES_key_ctx aes;
  memcpy(block, message, sizeof block);
  bool ecb = TC_AES_key_init(&aes, (TC_bytes){key, sizeof key}) == TC_OK &&
             TC_AES_ECB_encrypt(&aes, (TC_buffer){block, sizeof block}) == TC_OK &&
             memcmp(block, expected_ecb, sizeof block) == 0;
  TC_AES_key_ctx_clear(&aes);
  bool cmac = TC_AES_CMAC((TC_bytes){key, sizeof key}, (TC_bytes){message, sizeof message},
                          (TC_buffer){tag, sizeof tag}) == TC_OK &&
              memcmp(tag, expected_cmac, sizeof tag) == 0;
  char report[100];
  int length = snprintf(report, sizeof report,
                        "key_bits=128\nhardware_block=1\nsoftware_cmac=1\n"
                        "direct=%u\necb=%u\ncmac=%u\n",
                        direct, ecb, cmac);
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
  TC_secure_zero(tag, sizeof tag);
  FURI_LOG_I("TC_AES_MINIMAL", "direct=%u ecb=%u cmac=%u write=%u", direct, ecb, cmac, written);
  return direct && ecb && cmac && written ? 0 : 1;
}
