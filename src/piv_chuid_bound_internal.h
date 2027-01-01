/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_PIV_CHUID_BOUND_INTERNAL_H_
#define TC_PIV_CHUID_BOUND_INTERNAL_H_
#include <tiny_crypto/piv_chuid.h>

/* Read an unsigned TWIC CHUID whose bytes an accepted Security Object covers.
 * TC_PIV_CHUID_read offers this profile only under TC_FOOTGUN_UNSIGNED_CHUID. */
TC_TLV_result tc_piv_chuid_read_bound(TC_bytes encoded, TC_PIV_CHUID_encoding encoding,
                                      TC_PIV_CHUID* out);
#endif
