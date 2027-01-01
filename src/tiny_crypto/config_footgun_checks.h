/*
 * SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/* A footgun feature requires its switch. Checked after every option is
 * defined, so direct-source builds get the same errors as CMake builds.
 * Configuration: docs/configuration.md. Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_CONFIG_RESOLVING
#include "config.h"
#else

#if !TC_FOOTGUN_SINGLE_DES
#if TC_DES_CMAC_DES_GENERATE || TC_DES_CMAC_DES_GENERATE_ONESHOT ||                                \
    TC_DES_CMAC_DES_GENERATE_STREAM || TC_DES_CMAC_DES_VERIFY
#error "single-DES CMAC requires TC_FOOTGUN_SINGLE_DES=1"
#endif
#if TC_DES_CMAC_KDF_DES_COUNTER || TC_DES_CMAC_KDF_DES_FEEDBACK || TC_DES_CMAC_KDF_DES_PIPELINE
#error "the single-DES KDF PRF requires TC_FOOTGUN_SINGLE_DES=1"
#endif
#if TC_ENABLE_DES && TC_DES_PUBLIC && TC_DES_CONTEXT_KEYS == 1
#error "a single-key DES context requires TC_FOOTGUN_SINGLE_DES=1"
#endif
#if (TC_DES_BINDING_KEY_MASK & 1)
#error "single-DES binding key widths require TC_FOOTGUN_SINGLE_DES=1"
#endif
#endif
#if !TC_FOOTGUN_DES_WEAK_KEYS && TC_ENABLE_DES && !TC_DES_REJECT_WEAK_KEYS
#error "TC_DES_REJECT_WEAK_KEYS=0 requires TC_FOOTGUN_DES_WEAK_KEYS=1"
#endif
#if !TC_FOOTGUN_RSA_RAW && (TC_RSA_RAW_PUBLIC_MASK || TC_RSA_RAW_PRIVATE_MASK)
#error "every raw RSA operation requires TC_FOOTGUN_RSA_RAW=1"
#endif
#if !TC_FOOTGUN_EAX_PRIME && TC_AES_ENABLE_EAX_PRIME
#error "TC_AES_ENABLE_EAX_PRIME requires TC_FOOTGUN_EAX_PRIME=1"
#endif
#if !TC_FOOTGUN_CITE_TEST_OIDS && TC_PIV_CITE_TEST_OIDS
#error "TC_PIV_CITE_TEST_OIDS requires TC_FOOTGUN_CITE_TEST_OIDS=1"
#endif
#if !TC_FOOTGUN_UNSIGNED_CHUID && TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED
#error "TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED requires TC_FOOTGUN_UNSIGNED_CHUID=1"
#endif

#endif
