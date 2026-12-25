/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Startup of the images tools/measure_embedded_sizes.py links.
 *
 * The measured image holds what this file defines: an entry point that makes
 * RAM and the FPU ready, calls main and then stays in a loop. It has no C
 * library initialization, clock setup or interrupt handlers.
 *
 * With TC_WATERMARK the image runs under QEMU. The assembly harness in
 * tests/rust/stack supplies the entry point, paints the stack, calls
 * tc_size_entry and reports the deepest stack use. */
#include <stdint.h>

extern uint32_t __data_start[], __data_end[], __data_load[], __bss_start[], __bss_end[];
extern uint32_t stack_top[];
extern int main(void);

/* Copy .data from flash, clear .bss and enable the FPU. The linker script
 * aligns every bound to four bytes. */
static void memory_init(void)
{
#if defined(__ARM_FP)
  /* CPACR: full access to CP10 and CP11 (Armv7-M Architecture Reference
   * Manual section B3.2.20). */
  *(volatile uint32_t*)0xE000ED88u |= 0xFu << 20;
  __asm__ volatile("dsb\n\tisb");
#endif
  const uint32_t* source = __data_load;
  for (uint32_t* word = __data_start; word < __data_end; ++word)
    *word = *source++;
  for (uint32_t* word = __bss_start; word < __bss_end; ++word)
    *word = 0;
}

#if defined(TC_WATERMARK)
/* RISC-V linker relaxation addresses small data from gp. */
static inline void global_pointer_init(void)
{
#if defined(__riscv)
  __asm__ volatile(".option push\n\t.option norelax\n\t"
                   "la gp, __global_pointer$\n\t.option pop");
#endif
}

/* TC_PROBE of the harness, which treats 1 as success. */
int tc_size_entry(void)
{
  global_pointer_init();
  memory_init();
  return main() == 0;
}
#elif defined(__arm__)
__attribute__((section(".text.reset"), noreturn)) void reset(void)
{
  memory_init();
  (void)main();
  for (;;) {
  }
}

/* Initial stack pointer and reset vector. A product adds its handlers. */
__attribute__((section(".vectors"), used)) static const void* const vectors[2] = {stack_top,
                                                                                  (void*)reset};
#else
__attribute__((noreturn, used)) static void start(void)
{
  memory_init();
  (void)main();
  for (;;) {
  }
}

__attribute__((naked, section(".text.start"))) void _start(void)
{
  __asm__ volatile(".option push\n\t.option norelax\n\t"
                   "la gp, __global_pointer$\n\t.option pop\n\t"
                   "la sp, stack_top\n\tj start");
}
#endif
