// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef TC_DES_BINDINGS_INTERNAL_H_
#define TC_DES_BINDINGS_INTERNAL_H_

#include <tiny_crypto/des.h>

#if TC_DES_BINDING_KEY_MASK
/* An aligned array of 16 or 48 TC_DES_round_key rows followed by one byte
 * identifying the original key length. The caller owns and wipes the span. */
TC_status tc_des_binding_key_init(TC_buffer schedule, TC_bytes key);

#if TC_DES_BINDING_MASK(BLOCK_ENCRYPT)
TC_status tc_des_binding_encrypt_block(TC_bytes schedule, TC_buffer block);
#endif
#if TC_DES_BINDING_MASK(BLOCK_DECRYPT)
TC_status tc_des_binding_decrypt_block(TC_bytes schedule, TC_buffer block);
#endif

#if TC_DES_BINDING_CBC_MASK
typedef struct {
  uint8_t iv[TC_DES_BLOCKLEN];
  uint8_t active;
} tc_des_cbc_stream;
#endif

#if TC_DES_BINDING_MASK(CBC_ENCRYPT)
TC_status tc_des_binding_cbc_encrypt(TC_bytes schedule, tc_des_cbc_stream* stream,
                                     TC_buffer blocks);
#endif
#if TC_DES_BINDING_MASK(CBC_DECRYPT)
TC_status tc_des_binding_cbc_decrypt(TC_bytes schedule, tc_des_cbc_stream* stream,
                                     TC_buffer blocks);
#endif
#if TC_DES_BINDING_MASK(CBC_ENCRYPT_INVERSE)
TC_status tc_des_binding_cbc_encrypt_inverse(TC_bytes schedule, tc_des_cbc_stream* stream,
                                             TC_buffer blocks);
#endif
#if TC_DES_BINDING_MASK(CBC_DECRYPT_INVERSE)
TC_status tc_des_binding_cbc_decrypt_inverse(TC_bytes schedule, tc_des_cbc_stream* stream,
                                             TC_buffer blocks);
#endif
#endif
#endif
