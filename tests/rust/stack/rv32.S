/* SPDX-License-Identifier: GPL-2.0-or-later */
.equ UART, 0x10000000
.equ TEST_FINISHER, 0x100000

.section .text.start,"ax",@progbits
.global _start
.balign 4
_start:
    csrci mstatus, 8
    csrw mie, zero
    la t0, trap
    csrw mtvec, t0
    la t0, stack_bottom
    la t1, stack_top
    li t2, 0xa5a5a5a5
fill:
    sw t2, 0(t0)
    addi t0, t0, 4
    bltu t0, t1, fill
    mv sp, t1
    call TC_PROBE
    li t0, 1
    bne a0, t0, bad_answer

    la t0, stack_bottom
    la t1, stack_top
    li t2, 0xa5
scan:
    beq t0, t1, no_stack
    lbu t3, 0(t0)
    bne t2, t3, report
    addi t0, t0, 1
    j scan

report:
    /* Report the watermark over the emulated UART without touching the stack. */
    sub t0, t1, t0
    li t1, 12
    li t3, UART
digit:
    srl t2, t0, t1
    andi t2, t2, 15
    li t4, 9
    bleu t2, t4, decimal
    addi t2, t2, 'a' - 10
    j emit
decimal:
    addi t2, t2, '0'
emit:
    sb t2, 0(t3)
    addi t1, t1, -4
    bgez t1, digit
    li t2, 10
    sb t2, 0(t3)
    li t0, 0x5555
    j finish

bad_answer:
    li t0, 0x13333
    j finish
no_stack:
    li t0, 0x23333
    j finish
.balign 4
trap:
    li t0, 0x33333
finish:
    /* QEMU virt exits with the status in the high halfword. */
    li t1, TEST_FINISHER
    sw t0, 0(t1)
1:  wfi
    j 1b
