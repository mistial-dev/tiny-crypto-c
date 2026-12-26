/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_TEST_OPENSSL_OCSP_H
#define TC_TEST_OPENSSL_OCSP_H

#include "munit.h"
#include <openssl/ocsp.h>
#include <stdint.h>

/* OpenSSL sets producedAt from the wall clock. Replace it and re-sign the
 * response data so the fixture can be reproduced at the same evaluation time. */
static void tc_test_ocsp_set_produced_at(OCSP_BASICRESP* basic, time_t at, EVP_PKEY* key,
                                         const EVP_MD* hash)
{
  ASN1_GENERALIZEDTIME* produced =
      (ASN1_GENERALIZEDTIME*)(uintptr_t)OCSP_resp_get0_produced_at(basic);
  X509_ALGOR* algorithm = (X509_ALGOR*)(uintptr_t)OCSP_resp_get0_tbs_sigalg(basic);
  ASN1_BIT_STRING* signature = (ASN1_BIT_STRING*)(uintptr_t)OCSP_resp_get0_signature(basic);
  void* data = (void*)(uintptr_t)OCSP_resp_get0_respdata(basic);
  munit_assert_not_null(ASN1_GENERALIZEDTIME_set(produced, at));
  munit_assert_int(
      ASN1_item_sign(ASN1_ITEM_rptr(OCSP_RESPDATA), algorithm, NULL, signature, data, key, hash), >,
      0);
}

#endif
