/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The AES1 registers and bit macros the adapter uses, as plain memory. */
#ifndef TEST_STM32WBXX_H_
#define TEST_STM32WBXX_H_
#include <stdint.h>
typedef struct {
  volatile uint32_t CR, SR, DINR, DOUTR;
  volatile uint32_t KEYR0, KEYR1, KEYR2, KEYR3, KEYR4, KEYR5, KEYR6, KEYR7;
  volatile uint32_t IVR0, IVR1, IVR2, IVR3;
} test_aes_registers;
extern test_aes_registers test_aes1;
#define AES1 (&test_aes1)
enum {
  AES_CR_EN = 1,
  AES_CR_DATATYPE_1 = 4,
  AES_CR_DATATYPE = 6,
  AES_CR_MODE = 0x18,
  AES_CR_CHMOD_0 = 0x20,
  AES_CR_CHMOD = 0x60,
  AES_CR_CCFC = 0x80,
  AES_CR_KEYSIZE = 0x40000,
  AES_SR_CCF = 1
};
#define SET_BIT(reg, bits) ((reg) |= (uint32_t)(bits))
#define CLEAR_BIT(reg, bits) ((reg) &= ~(uint32_t)(bits))
#define READ_BIT(reg, bits) ((reg) & (uint32_t)(bits))
#define MODIFY_REG(reg, mask, value) ((reg) = ((reg) & ~(uint32_t)(mask)) | (uint32_t)(value))
#endif
