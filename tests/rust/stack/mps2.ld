/* SPDX-License-Identifier: GPL-2.0-or-later */
ENTRY(reset)

MEMORY {
  CODE (rx) : ORIGIN = 0x00000000, LENGTH = 1M
  RAM (rw) : ORIGIN = 0x20000000, LENGTH = 16K
}

stack_bottom = ORIGIN(RAM);
stack_top = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS {
  .vectors : { KEEP(*(.vectors)) } > CODE
  .text : { *(.text .text.*) } > CODE
  .rodata : { *(.rodata .rodata.*) } > CODE
  .data : { *(.data .data.*) } > RAM
  .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) } > RAM
}

ASSERT(SIZEOF(.data) + SIZEOF(.bss) == 0, "stack probe requires no static RAM")
