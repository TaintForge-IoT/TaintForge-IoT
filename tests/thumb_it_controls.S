/* Fixed Thumb predication regressions. stdin = [mode, predicate, old, new]. */
.syntax unified
.arch armv7-a
.thumb
.text
.global _start, select_end, arithmetic_end, fixed_end, unsupported_end
.thumb_func
_start:
    movs r0, #0
    ldr r1, =buffer
    movs r2, #4
    movs r7, #3
    svc #0
    ldrb r4, [r1]
    ldrb r2, [r1, #1]
    ldrb r3, [r1, #2]
    ldrb r5, [r1, #3]
    cmp r4, #0
    beq select
    cmp r4, #1
    beq arithmetic
    cmp r4, #2
    beq fixed
    cmp r4, #3
    beq memory
    cmp r4, #4
    beq flags

    /* HI needs different flag semantics. */
    cmp r2, #1
    it hi
    movhi r3, r5
    b unsupported_end
memory:
    cmp r2, #1
    it eq
    ldrbeq r3, [r1, #1]
    b unsupported_end
flags:
    cmp r2, #1
    it eq
    addseq.w r3, r3, #1
unsupported_end:
    beq yes
    b no
select:
    cmp r2, #1
    it eq
    moveq r3, r5
    cmp r3, #7
select_end:
    beq yes
    b no
fixed:
    mov.w r0, #9
    cmp r0, #9
    it ne
    movne r3, r5
    cmp r3, #7
fixed_end:
    beq yes
    b no
arithmetic:
    mov.w r3, #4
    cmp r2, #1
    /* An NE-first four-slot mask. Both paths fold to distinct constants. */
    ittee ne
    addne r3, #3
    eorne.w r3, r3, #1
    subeq r3, #1
    addeq.w r3, r3, #5
    cmp r3, #8
arithmetic_end:
    beq yes
no:
    movs r0, #10
    b finish
yes:
    movs r0, #11
finish:
    movs r7, #1
    svc #0
.bss
.balign 4
buffer: .space 4
.section .note.GNU-stack,"",%progbits
