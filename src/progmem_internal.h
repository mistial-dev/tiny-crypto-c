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
/* The byte, 16-bit, 32-bit or 64-bit word at a pointer into a table. */
#define TC_FLASH_BYTE(pointer) pgm_read_byte(pointer)
#define TC_FLASH_WORD(pointer) pgm_read_word(pointer)
#define TC_FLASH_DWORD(pointer) pgm_read_dword(pointer)
#ifdef pgm_read_qword
#define TC_FLASH_QWORD(pointer) pgm_read_qword(pointer)
#else
/* avr-libc < 2.0 has no 64-bit flash read. Assemble two little-endian dwords
 * the way the compiler laid the constant out. */
#define TC_FLASH_QWORD(pointer)                                                                    \
  (((uint64_t)pgm_read_dword((const uint32_t*)(pointer) + 1) << 32) |                              \
   (uint64_t)pgm_read_dword((const uint32_t*)(pointer)))
#endif
/* Reads from a table that may sit above the first 64 KiB of flash. table names
 * an array object, byte is an offset in bytes and index counts elements of the
 * read width. Parts without RAMPZ have no far reads. */
#if defined(__AVR_HAVE_RAMPZ__)
#define TC_FLASH_HAS_FAR_READS 1
#define TC_FLASH_FAR_BYTE(table, byte)                                                             \
  pgm_read_byte_far(pgm_get_far_address(table) + (uint32_t)(byte))
#define TC_FLASH_FAR_WORD(table, index)                                                            \
  pgm_read_word_far(pgm_get_far_address(table) + (uint32_t)(index) * 2u)
#define TC_FLASH_FAR_DWORD(table, index)                                                           \
  pgm_read_dword_far(pgm_get_far_address(table) + (uint32_t)(index) * 4u)
#endif
/* Copy length bytes of a table into SRAM. */
#define TC_FLASH_COPY(destination, table, length) memcpy_P((destination), (table), (length))
#else
#define TC_FLASH_STORAGE
#define TC_FLASH_BYTE(pointer) (*(pointer))
#define TC_FLASH_WORD(pointer) (*(pointer))
#define TC_FLASH_DWORD(pointer) (*(pointer))
#define TC_FLASH_QWORD(pointer) (*(pointer))
#define TC_FLASH_COPY(destination, table, length) memcpy((destination), (table), (length))
#endif

#ifndef TC_FLASH_FAR_BYTE
#define TC_FLASH_FAR_BYTE(table, byte) TC_FLASH_BYTE((const uint8_t*)(table) + (byte))
#define TC_FLASH_FAR_WORD(table, index) TC_FLASH_WORD(&(table)[index])
#define TC_FLASH_FAR_DWORD(table, index) TC_FLASH_DWORD(&(table)[index])
#endif

#endif
