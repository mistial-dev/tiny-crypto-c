/* SPDX-License-Identifier: GPL-2.0-or-later */
ENTRY(_start)

MEMORY { RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 32M }

SECTIONS {
  .text : { KEEP(*(.text.start)) *(.text .text.*) } > RAM
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > RAM
  .data : { *(.data .data.* .sdata .sdata.*) } > RAM
  .bss (NOLOAD) : { *(.bss .bss.* .sbss .sbss.*) *(COMMON) } > RAM
  .probe_stack (NOLOAD) : ALIGN(16) {
    stack_bottom = .;
    . += 4096;
    stack_top = .;
  } > RAM
}

ASSERT(SIZEOF(.data) + SIZEOF(.bss) == 0, "stack probe requires no static RAM")
