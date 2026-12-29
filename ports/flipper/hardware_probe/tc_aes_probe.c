/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <furi.h>
#include <storage/storage.h>
#include <stm32wbxx.h>
#include <tiny_crypto/aes.h>
#include <tiny_crypto/crypto_hal.h>
#include <stdio.h>
#include <string.h>

#define BYTES(array)  ((TC_bytes){array, sizeof array})
#define BUFFER(array) ((TC_buffer){array, sizeof array})

static const uint8_t key[16] =
    {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t message[16] =
    {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
static const uint8_t iv[16] =
    {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t expected_ecb[16] =
    {0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97};
static const uint8_t expected_cbc[16] =
    {0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d};
static const uint8_t expected_cmac[16] =
    {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c};
static uint8_t response[2064];
static uint8_t signed_message[2071];
static uint8_t tag[16];

static bool check_ecb(void) {
    struct TC_AES_key_ctx context;
    uint8_t block[16];
    memcpy(block, message, sizeof block);
    bool valid = TC_AES_key_init(&context, BYTES(key)) == TC_OK &&
                 TC_AES_ECB_encrypt(&context, BUFFER(block)) == TC_OK &&
                 memcmp(block, expected_ecb, sizeof block) == 0;
    TC_AES_key_ctx_clear(&context);
    return valid;
}

static bool check_cbc(void) {
    struct TC_AES_ctx context;
    uint8_t block[16];
    memcpy(block, message, sizeof block);
    bool valid = TC_AES_init(&context, BYTES(key)) == TC_OK &&
                 TC_AES_set_iv(&context, BYTES(iv)) == TC_OK &&
                 TC_AES_CBC_encrypt(&context, BUFFER(block)) == TC_OK &&
                 memcmp(block, expected_cbc, sizeof block) == 0;
    TC_AES_ctx_clear(&context);
    return valid;
}

static bool check_cmac(void) {
    uint8_t output[16];
    bool valid = TC_AES_CMAC(BYTES(key), BYTES(message), BUFFER(output)) == TC_OK &&
                 memcmp(output, expected_cmac, sizeof output) == 0;
    TC_secure_zero(output, sizeof output);
    return valid;
}

static bool check_direct(void) {
#if TC_AES_HARDWARE_BLOCK
    uint8_t block[16];
    memcpy(block, message, sizeof block);
    if(TC_crypto_hal_aes_encrypt_block(key, sizeof key, block) != TC_OK ||
       memcmp(block, expected_ecb, sizeof block) != 0)
        return false;
    memcpy(block, message, sizeof block);
    return TC_crypto_hal_aes_encrypt_block(key, 24, block) == TC_RESULT_UNSUPPORTED &&
           memcmp(block, message, sizeof block) == 0;
#else
    return true;
#endif
}

static bool bulk_once(uint32_t* elapsed) {
    static const uint8_t header[7] = {0x90, 0xaf, 0x00, 0x00, 0x00, 0x08, 0x00};
    struct TC_AES_ctx context;
    for(size_t i = 0; i < 2048; ++i)
        response[i] = (uint8_t)i;
    memset(response + 2048, 0, sizeof response - 2048);
    response[2048] = 0x80;
    memcpy(signed_message, header, sizeof header);
    uint32_t start = DWT->CYCCNT;
    bool valid = TC_AES_init(&context, BYTES(key)) == TC_OK &&
                 TC_AES_set_iv(&context, BYTES(iv)) == TC_OK &&
                 TC_AES_CBC_encrypt(&context, BUFFER(response)) == TC_OK;
    if(valid) {
        memcpy(signed_message + sizeof header, response, sizeof response);
        valid = TC_AES_CMAC(BYTES(key), BYTES(signed_message), BUFFER(tag)) == TC_OK;
    }
    *elapsed = DWT->CYCCNT - start;
    TC_AES_ctx_clear(&context);
    return valid;
}

static void hex16(char output[33], const uint8_t input[16]) {
    static const char digits[] = "0123456789abcdef";
    for(size_t i = 0; i < 16; ++i) {
        output[2 * i] = digits[input[i] >> 4];
        output[2 * i + 1] = digits[input[i] & 15];
    }
    output[32] = '\0';
}

int32_t tc_aes_probe_app(void* context) {
    (void)context;
    bool direct = check_direct();
    bool ecb = check_ecb();
    bool cbc = check_cbc();
    bool cmac = check_cmac();
    uint32_t cycles = UINT32_MAX;
    bool bulk = true;
    for(size_t i = 0; i < 5; ++i) {
        uint32_t sample;
        if(!bulk_once(&sample)) {
            bulk = false;
            break;
        }
        if(sample < cycles) cycles = sample;
    }
    char first[33], last[33], mac[33], report[320];
    hex16(first, response);
    hex16(last, response + sizeof response - 16);
    hex16(mac, tag);
    int length = snprintf(
        report,
        sizeof report,
        "mode=%s\nblock_hook=%u\ncbc_hook=%u\ncmac_batch_hook=%u\n"
        "direct=%u\necb=%u\ncbc=%u\ncmac=%u\nbulk=%u\n"
        "min_cycles=%lu\ncbc_first=%s\ncbc_last=%s\ntag=%s\n",
#if TC_AES_HARDWARE_BLOCK
        "aes1",
#else
        "software",
#endif
        TC_AES_HARDWARE_BLOCK,
        TC_AES_HARDWARE_CBC_ENCRYPT,
        TC_AES_HARDWARE_CBC_MAC,
        direct,
        ecb,
        cbc,
        cmac,
        bulk,
        (unsigned long)cycles,
        first,
        last,
        mac);
    Storage* storage = furi_record_open(RECORD_STORAGE);
    File* file = storage_file_alloc(storage);
    bool written =
        length > 0 && (size_t)length < sizeof report &&
        storage_file_open(file, APP_DATA_PATH("result.txt"), FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
        storage_file_write(file, report, (size_t)length) == (size_t)length;
    storage_file_close(file);
    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);
    TC_secure_zero(response, sizeof response);
    TC_secure_zero(signed_message, sizeof signed_message);
    TC_secure_zero(tag, sizeof tag);
    FURI_LOG_I(
        "TC_AES_PROBE",
        "mode=%s checks=%u%u%u%u%u cycles=%lu write=%u",
#if TC_AES_HARDWARE_BLOCK
        "aes1",
#else
        "software",
#endif
        direct,
        ecb,
        cbc,
        cmac,
        bulk,
        (unsigned long)cycles,
        written);
    return direct && ecb && cbc && cmac && bulk && written ? 0 : 1;
}
