/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_NRF52840_CC310_H_
#define TC_NRF52840_CC310_H_

#include <tiny_crypto/common.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Call nrf_crypto_init() before using this source. Keep the SDK's CC310 RNG
 * initialized; the source is borrowed and has no application-owned state. */
TC_random_source tc_nrf52840_cc310_random_source(void);

#ifdef __cplusplus
}
#endif
#endif
