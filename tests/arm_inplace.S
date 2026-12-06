.syntax unified
.arch armv7-a
.arm

.section .body,"ax",%progbits
body:
    .word 0
entry:
.if mode == 0
    .if scenario == 2
        mov r0, #42
    .else
        .word 0
    .endif
    .if scenario == 4
        .space 16
    .else
        .space 8
    .endif
.else
    .space 8
.endif
body_end:

.data
    .word 23
.bss
scratch:
    .space 8

.section .stage,"ax",%progbits
.global _start
_start:
    ldr r0, =body
    adr r1, decoded
    mov r2, #(body_end - body)
.if scenario == 1
    add r0, r0, #4
    add r1, r1, #4
    sub r2, r2, #4
.endif
1:  ldr r3, [r1], #4
    str r3, [r0], #4
    subs r2, r2, #4
    bne 1b
.if scenario == 3
    ldr r0, =scratch
    str r1, [r0]
.endif
.if mode == 0
    ldr r0, =entry
.else
    ldr r0, =entry + 1
.endif
.if scenario == 4
    mov r4, #0
    adr lr, again
    bx r0
again:
    add r0, r0, #8
.endif
    bx r0
.balign 4
decoded:
    .word 0x12345678
.if mode == 0
    .if scenario == 4
        cmp r4, #0
        bxeq lr
    .endif
    mov r0, #42
    mov r7, #1
    svc #0
.else
    .thumb
    .if mode == 1
        movs r0, #42
        movs r7, #1
        svc #0
        nop
    .else
        movw r0, #42
        movs r7, #1
        svc #0
    .endif
.endif
