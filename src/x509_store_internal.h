/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_X509_STORE_INTERNAL_H_
#define TC_X509_STORE_INTERNAL_H_
#include <tiny_crypto/x509_store.h>

#if TC_X509_NEEDS_PATH_SEARCH || TC_X509_NEEDS_STORE_SNAPSHOT || TC_ENABLE_X509_OCSP_VERIFY
/* Borrow the array for as long as the source is used. */
TC_TLV_result tc_x509_store_array_source(const TC_X509_store_array* array,
                                         TC_X509_store_source* out);
#endif
#endif
