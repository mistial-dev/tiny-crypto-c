/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PIV_SECURITY_INTERNAL_H_
#define TC_PIV_SECURITY_INTERNAL_H_
#include <tiny_crypto/piv_security.h>

#if TC_PIV_NEEDS_SECURITY
TC_TLV_result tc_piv_security_read(TC_bytes encoded, TC_PIV_security_encoding encoding,
                                   TC_PIV_security_object* out);
#endif
#if TC_ENABLE_CREDENTIAL || (TC_ENABLE_PIV_OBJECTS && TC_PIV_ENABLE_SECURITY)
TC_TLV_result tc_piv_security_group_find(const TC_PIV_security_object* object, uint16_t container,
                                         unsigned* number);
#endif
#endif
