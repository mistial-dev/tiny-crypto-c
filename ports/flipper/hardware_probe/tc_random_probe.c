/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <furi.h>
#include <storage/storage.h>
#include <tc_flipper_random.h>
#include <tiny_crypto/drbg.h>
#include <stdio.h>
#include <string.h>

#if !TC_ENABLE_DRBG || !TC_DRBG_HMAC_SHA256 || TC_ENABLE_AES
#error "This probe requires SHA-256 HMAC_DRBG without AES"
#endif

typedef struct {
    TC_random_source hardware;
    unsigned calls;
    size_t last_length;
} EntropyCounter;

static TC_DRBG drbg;

static TC_status counted_entropy(void* user, uint8_t* output, size_t length) {
    EntropyCounter* counter = user;
    ++counter->calls;
    counter->last_length = length;
    return counter->hardware.fill(counter->hardware.context, output, length);
}

int32_t tc_random_probe_app(void* context) {
    (void)context;
    TC_random_source hardware = tc_flipper_random_source();
    uint8_t first[32], second[32], generated[32];
    bool hal_random = hardware.fill(hardware.context, first, sizeof first) == TC_OK &&
                      hardware.fill(hardware.context, second, sizeof second) == TC_OK &&
                      memcmp(first, second, sizeof first) != 0;
    EntropyCounter counter = {.hardware = hardware, .calls = 0, .last_length = 0};
    TC_random_source entropy = {counted_entropy, &counter};
    TC_DRBG_config config = {0};
    config.mechanism = TC_DRBG_HMAC;
    config.hash = TC_HASH_SHA256;
    const TC_bytes empty = {NULL, 0};
    bool instantiated = TC_DRBG_instantiate(&drbg, &config, entropy, empty, empty) == TC_DRBG_OK &&
                        counter.calls == 1 && counter.last_length == 48;
    bool generated_ok = false, reseeded = false, source_ok = false;
    if(instantiated) {
        generated_ok =
            TC_DRBG_generate(&drbg, (TC_buffer){first, sizeof first}, 0, empty) == TC_DRBG_OK &&
            TC_DRBG_generate(&drbg, (TC_buffer){second, sizeof second}, 0, empty) == TC_DRBG_OK &&
            memcmp(first, second, sizeof first) != 0;
        reseeded = TC_DRBG_reseed(&drbg, empty) == TC_DRBG_OK && counter.calls == 2 &&
                   counter.last_length == 32;
        TC_random_source drbg_source = TC_DRBG_random_source(&drbg);
        source_ok = drbg_source.fill(drbg_source.context, generated, sizeof generated) == TC_OK;
    }
    TC_DRBG_uninstantiate(&drbg);
    char report[150];
    int length = snprintf(
        report,
        sizeof report,
        "hardware_rng=%u\ninstantiate=%u\ngenerate=%u\n"
        "reseed=%u\ndrbg_source=%u\nentropy_calls=%u\n",
        hal_random,
        instantiated,
        generated_ok,
        reseeded,
        source_ok,
        counter.calls);
    Storage* storage = furi_record_open(RECORD_STORAGE);
    File* file = storage_file_alloc(storage);
    bool written =
        length > 0 && (size_t)length < sizeof report &&
        storage_file_open(file, APP_DATA_PATH("result.txt"), FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
        storage_file_write(file, report, (size_t)length) == (size_t)length;
    storage_file_close(file);
    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);
    TC_secure_zero(first, sizeof first);
    TC_secure_zero(second, sizeof second);
    TC_secure_zero(generated, sizeof generated);
    FURI_LOG_I(
        "TC_RANDOM_PROBE",
        "rng=%u drbg=%u reseed=%u write=%u",
        hal_random,
        generated_ok,
        reseeded,
        written);
    return hal_random && instantiated && generated_ok && reseeded && source_ok && written ? 0 : 1;
}
