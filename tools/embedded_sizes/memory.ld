/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Image layout for tools/measure_embedded_sizes.py. The script sets
 * FLASH_ORIGIN and RAM_ORIGIN for the QEMU machine with --defsym. The last
 * 64 KiB of RAM holds the stack. */
MEMORY {
  FLASH (rx) : ORIGIN = FLASH_ORIGIN, LENGTH = 1M
  RAM (rw)   : ORIGIN = RAM_ORIGIN, LENGTH = 256K
}

SECTIONS {
  .text : { KEEP(*(.vectors)) KEEP(*(.text.start)) *(.text .text.*) . = ALIGN(4); } > FLASH
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) *(.ARM.exidx*) . = ALIGN(4); } > FLASH
  .data : ALIGN(4) {
    __data_start = .;
    *(.data .data.*)
    __global_pointer$ = . + 0x800;
    *(.sdata .sdata.*)
    . = ALIGN(4);
    __data_end = .;
  } > RAM AT > FLASH
  __data_load = LOADADDR(.data);
  .bss (NOLOAD) : ALIGN(4) {
    __bss_start = .;
    *(.sbss .sbss.*) *(.bss .bss.*) *(COMMON)
    . = ALIGN(4);
    __bss_end = .;
  } > RAM
  stack_top = ORIGIN(RAM) + LENGTH(RAM);
  stack_bottom = stack_top - 64K;
  ASSERT(__bss_end <= stack_bottom, "static RAM overlaps the stack")
}
