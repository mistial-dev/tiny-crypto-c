/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Placement and reads of constant tables. AVR has separate program and data
 * address spaces, and plain const arrays are copied into scarce SRAM at
 * startup, so tables need PROGMEM placement and explicit reads there. Other
 * targets use normal memory accesses. TC_AVR_PROGMEM=0 keeps the tables in
 * SRAM. */
#ifndef TC_PROGMEM_INTERNAL_H_
#define TC_PROGMEM_INTERNAL_H_

#include <string.h>
#include <tiny_crypto/common.h>

#if defined(__AVR__) && TC_AVR_PROGMEM
#include <avr/pgmspace.h>
/* Attribute that places a constant table. */
#define TC_FLASH_STORAGE PROGMEM
/* The byte or 32-bit word at a pointer into a table. */
#define TC_FLASH_BYTE(pointer) pgm_read_byte(pointer)
#define TC_FLASH_DWORD(pointer) pgm_read_dword(pointer)
/* Copy length bytes of a table into SRAM. */
#define TC_FLASH_COPY(destination, table, length) memcpy_P((destination), (table), (length))
#else
#define TC_FLASH_STORAGE
#define TC_FLASH_BYTE(pointer) (*(pointer))
#define TC_FLASH_DWORD(pointer) (*(pointer))
#define TC_FLASH_COPY(destination, table, length) memcpy((destination), (table), (length))
#endif

#endif
