/* SPDX-License-Identifier: GPL-2.0-or-later */
.syntax unified
.thumb

.equ SYS_WRITE0, 0x04
.equ SYS_EXIT_EXTENDED, 0x20
.equ APPLICATION_EXIT, 0x20026

.section .vectors,"a",%progbits
.align 2
.word stack_top
.word reset
.rept 14
.word fault
.endr

.section .text.reset,"ax",%progbits
.global reset
.thumb_func
reset:
    /* Keep interrupts and the measurement code off the probe's stack. */
    cpsid i
    ldr r0, =stack_bottom
    ldr r1, =stack_top
    ldr r2, =0xa5c37b19
fill:
    str r2, [r0], #4
    cmp r0, r1
    blo fill
    bl TC_PROBE
    cmp r0, #1
    bne bad_answer

    ldr r0, =stack_bottom
    ldr r1, =stack_top
    ldr r2, =0xa5c37b19
scan:
    cmp r0, r1
    beq no_stack
    ldr r3, [r0]
    cmp r3, r2
    bne report
    adds r0, #4
    b scan

report:
    /* The first changed word gives the observed depth, rounded up to a word. */
    subs r4, r1, r0
    sub sp, #8
    mov r1, sp
    movs r2, #12
digit:
    lsr r0, r4, r2
    and r0, #15
    adds r0, #'0'
    cmp r0, #'9'
    it hi
    addhi r0, #'a' - '0' - 10
    strb r0, [r1], #1
    subs r2, #4
    bge digit
    movs r0, #10
    strb r0, [r1]
    movs r0, #0
    strb r0, [r1, #1]
    mov r1, sp
    movs r0, #SYS_WRITE0
    bkpt #0xab
    add sp, #8
    movs r2, #0
    b exit

bad_answer:
    movs r2, #1
    b exit
no_stack:
    movs r2, #2
    b exit
.thumb_func
fault:
    movs r2, #3
exit:
    /* Semihosting returns the status directly to the test runner. */
    sub sp, #8
    ldr r1, =APPLICATION_EXIT
    str r1, [sp]
    str r2, [sp, #4]
    mov r1, sp
    movs r0, #SYS_EXIT_EXTENDED
    bkpt #0xab
    b .
