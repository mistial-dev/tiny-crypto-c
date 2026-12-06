/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_LDS_INTERNAL_H_
#define TC_LDS_INTERNAL_H_

#include <tiny_crypto/lds.h>

#define TC_LDS_NEEDS_CONTENT ((TC_LDS_OPERATIONS & TC_LDS_OP_CONTENT) || TC_ENABLE_CREDENTIAL)
#define TC_LDS_NEEDS_CHECK (TC_LDS_HASH_CHECK_ALGORITHMS || TC_ENABLE_CREDENTIAL)
#define TC_LDS_NEEDS_FIND ((TC_LDS_OPERATIONS & TC_LDS_OP_HASH_FIND) || TC_LDS_NEEDS_CHECK)
#define TC_LDS_NEEDS_READ                                                                          \
  ((TC_LDS_OPERATIONS & TC_LDS_OP_READ) || TC_LDS_NEEDS_CONTENT || TC_LDS_NEEDS_FIND)

/* Shared engines for public parsing and composed credential verification. */
TC_TLV_result tc_lds_read(TC_bytes encoded, const TC_TLV_limits* limits, TC_TLV_frames frames,
                          size_t* work, TC_LDS_security_object* out);
TC_TLV_result tc_lds_read_content(TC_bytes octets, const TC_TLV_limits* limits,
                                  TC_TLV_frames frames, size_t* work, TC_buffer buffer,
                                  TC_LDS_security_object* out);
TC_TLV_result tc_lds_hash_find(const TC_LDS_security_object* object, unsigned number,
                               const TC_TLV_limits* limits, TC_TLV_frames frames, size_t* work,
                               TC_bytes* out);
TC_TLV_result tc_lds_hash_check(const TC_LDS_security_object* object, unsigned number,
                                const TC_bytes* parts, size_t count, const TC_TLV_limits* limits,
                                TC_TLV_frames frames, size_t* work, int* matched);

#endif
