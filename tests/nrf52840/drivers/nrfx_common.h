/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_NRFX_COMMON_H_
#define TEST_NRFX_COMMON_H_
#include <stdbool.h>
static inline bool nrfx_is_in_ram(const void* address)
{
  return address != NULL;
}
#endif
