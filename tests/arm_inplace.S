.syntax unified
.arch armv7-a
.arm

.section .body,"ax",%progbits
body:
    .word 0
.if scenario == 5
    .word 0
.endif
entry:
.if scenario == 9
    .space input_end - input_start
.elseif mode == 0
    .if scenario == 2
        mov r0, #42
    .else
        .word 0
    .endif
    .if scenario == 6
        mov r7, #1
        svc #0
    .elseif (scenario == 4) || (scenario == 8)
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
.if scenario == 5
    @ Write the first word and leave an unwritten hole before entry.
    ldr r3, [r1], #8
    str r3, [r0], #8
    sub r2, r2, #8
.elseif scenario == 6
    @ The original successor already executes, but the stage never wrote it.
    mov r2, #8
.endif
.if scenario == 7
    ldr r3, =__ehdr_start
    ldr r4, [r3]
    str r4, [r3]
.endif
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
.elseif scenario == 9
    ldr r0, =scratch
    mov r1, #0x5a
    strb r1, [r0]
.elseif scenario == 10
    ldr r0, =__packed_end
    mov r1, #1
    strb r1, [r0]
.elseif scenario == 11
    mov r4, #42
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
.if scenario == 8
    mov r6, r0
    movw r0, #0x0f00
    movt r0, #5           @ CLONE_VM, FS, FILES, SIGHAND, THREAD, SYSVSEM
    sub r1, sp, #256
    mov r2, #0
    mov r3, #0
    mov r4, #0
    mov r7, #120
    bx r6
.else
    bx r0
.endif
.balign 4
decoded:
    .word 0x12345678
.if scenario == 5
    .word 0
.endif
.if scenario == 9
input_start:
    sub sp, sp, #4
    mov r0, #0
    mov r1, sp
    mov r2, #1
    mov r7, #3
    svc #0
    cmp r0, #1
    bne input_done
    movw r4, #:lower16:scratch
    movt r4, #:upper16:scratch
    ldrb r2, [r4]
    ldrb r3, [sp]
    eor r3, r3, r2
    strb r3, [sp]
    mov r0, #1
    mov r2, #1
    mov r7, #4
    svc #0
input_done:
    mov r0, #42
    mov r7, #1
    svc #0
input_end:
.elseif mode == 0
    .if scenario == 4
        cmp r4, #0
        bxeq lr
    .elseif scenario == 8
        nop
        svc #0
    .endif
    .if scenario == 11
        mov r0, r4
    .else
        mov r0, #42
    .endif
    .if scenario == 8
        mov r7, #248       @ Either thread can exit the group with the same status.
    .else
        mov r7, #1
    .endif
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
