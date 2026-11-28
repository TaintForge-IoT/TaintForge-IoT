/* The target is a single harmless BX LR. Only scenario 0 gives every byte
 * a live store from the stage that is subsequently released. */
.syntax unified
.arm
.text
.global _start
_start:
    mov r0, #0
    bl map_page
    mov r8, r0
    mov r0, #0
    bl map_page
    mov r9, r0
    adr r2, return_insn
    ldr r1, [r2]
.if SCENARIO == 3
    /* A zero ARM instruction falls through to BX LR. The retired writer
     * stores that zero, but the replacement mapping supplies its own zero. */
    str r1, [r8, #4]
    mov r1, #0
.else
    str r1, [r8]
.endif
    adr r2, writer
    ldm r2, {r3,r4}
    stm r9, {r3,r4}

    mov r0, r8
.if SCENARIO == 2
    add r0, r0, #4
.endif
    blx r9

.if SCENARIO == 3
    mov r0, r8
    bl map_page
    cmp r0, r8
    bne fail
    adr r2, return_insn
    ldr r1, [r2]
    str r1, [r8, #4]
.endif
    adr lr, success
    mov r0, r9
.if SCENARIO == 4
    add r0, r0, #1
.endif
    mov r1, #4096
    mov r7, #91
    svc #0
    bx r8

success:
    mov r0, #42
    b quit
fail:
    mov r0, #77
quit:
    mov r7, #1
    svc #0

map_page:
    mov r1, #4096
    mov r2, #7
    cmp r0, #0
    moveq r3, #0x22
    movne r3, #0x32
    mvn r4, #0
    mov r5, #0
    mov r7, #192
    svc #0
    cmn r0, #4096
    bcs fail
    bx lr

writer:
.if SCENARIO == 1
    strb r1, [r0]
.else
    str r1, [r0]
.endif
return_insn:
    bx lr
.section .note.GNU-stack,"",%progbits
