/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_RSA_PADDING_INTERNAL_H_
#define TC_RSA_PADDING_INTERNAL_H_
#include <tiny_crypto/rsa.h>
#include "hash_dispatch_internal.h"

/* Hash scratch for one padding operation: a digest-sized block (64 bytes)
 * and a hash context. Both are wiped by the caller. */
typedef struct {
  uint8_t* block;
  TC_hash_context* context;
} tc_rsa_hash_scratch;

TC_RSA_result tc_rsa_mgf1_cost(TC_hash_algorithm hash, size_t seed_length, size_t length,
                               size_t* cost);
TC_RSA_result tc_rsa_mgf1_xor(TC_hash_algorithm hash, TC_bytes seed, uint8_t* output, size_t length,
                              uint8_t* block, TC_hash_context* workspace, uint32_t* work);
TC_RSA_result tc_rsa_pss_parameters(size_t length, size_t bits, TC_hash_algorithm hash,
                                    TC_hash_algorithm mgf_hash, size_t salt_length,
                                    tc_hash_info* info, size_t* cost);
TC_RSA_result tc_rsa_pss_cost(size_t length, size_t bits, TC_hash_algorithm hash,
                              TC_hash_algorithm mgf_hash, size_t salt_length, size_t* cost);
TC_RSA_result tc_rsa_pss_plan(size_t length, size_t bits, TC_hash_algorithm hash,
                              TC_hash_algorithm mgf_hash, size_t digest_length, size_t salt_length,
                              tc_hash_info* info, size_t* cost);
TC_RSA_result tc_rsa_pss_prepare(size_t length, size_t bits, TC_hash_algorithm hash,
                                 TC_hash_algorithm mgf_hash, size_t digest_length,
                                 size_t salt_length, uint32_t* work, tc_hash_info* info);
TC_RSA_result tc_rsa_pss_encode(const TC_RSA_pss_options* options, TC_buffer output, size_t bits,
                                TC_bytes digest, TC_bytes salt, tc_rsa_hash_scratch hashes,
                                uint32_t* work);
TC_RSA_result tc_rsa_pss_check(const TC_RSA_pss_options* options, TC_buffer message, size_t bits,
                               TC_bytes digest, tc_rsa_hash_scratch hashes, uint32_t* work);
TC_RSA_result tc_rsa_oaep_parameters(size_t length, TC_hash_algorithm hash,
                                     TC_hash_algorithm mgf_hash, size_t label_length,
                                     tc_hash_info* info, size_t* cost);
TC_RSA_result tc_rsa_oaep_cost(size_t length, TC_hash_algorithm hash, TC_hash_algorithm mgf_hash,
                               size_t label_length, size_t* cost);
TC_RSA_result tc_rsa_oaep_prepare(size_t length, TC_hash_algorithm hash, TC_hash_algorithm mgf_hash,
                                  TC_bytes label, uint32_t* work, tc_hash_info* info);
TC_RSA_result tc_rsa_oaep_encode(const TC_RSA_oaep_options* options, TC_buffer output,
                                 TC_bytes message, TC_bytes seed, tc_rsa_hash_scratch hashes,
                                 uint32_t* work);
TC_RSA_result tc_rsa_oaep_decode(const TC_RSA_oaep_options* options, TC_buffer input,
                                 tc_rsa_hash_scratch hashes, uint32_t* work, TC_bytes* message);
#endif
