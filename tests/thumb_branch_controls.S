/* Distinguish a Thumb register test from a test of APSR.Z, and exercise wide branches. */
.file "thumb_branch_controls.S"
.syntax unified
.arch armv7-a
.thumb
.text
.global _start, guarded, fixed_reg, fixed_flags, opaque, stored, indexed, it_end, flag_writer
.global wide_branch, direct_cbz, direct_cbnz, arm_entry
.thumb_func
_start:
    movs r0, #0
    ldr r1, =buffer
    movs r2, #64
    movs r7, #3
    svc #0
    ldrb r4, [r1]
    cmp r4, #1
    beq do_store
    cmp r4, #2
    beq do_it
    cmp r4, #3
    beq do_index
    cmp r4, #4
    beq do_arm
    cmp r4, #5
    beq do_flags
    cmp r4, #6
    beq do_cbz
    cmp r4, #7
    beq do_cbnz
    cmp r4, #8
    beq do_wide

    ldrb r3, [r1, #1]
    cmp r3, #'F'
    bne done
    cmp r3, #'F'
guarded:
    bne done
    mov.w r3, #0
    cmp r3, #0
fixed_reg:
    bne done
    ldrb r3, [r1, #1]
    cmp r3, #'F'
    mov.w r0, #0
    cmp r0, #0
fixed_flags:
    bne done
    eor.w r0, r3, #0xff
    cmp r0, #0
opaque:
    bne done
done:
    movs r0, #0
    movs r7, #1
    svc #0

do_store:
    mov.w r0, #0
    strb r0, [r1, #1]
    ldrb r0, [r1, #1]
    cmp r0, #0
stored:
    beq done
    b done
do_index:
    ldrb r3, [r1, #1]
    ldrb r0, [r1, r3]
    cmp r0, #0
indexed:
    beq done
    b done
do_it:
    ldrb r3, [r1, #1]
    cmp r3, #1
    it eq
    moveq r3, #0
    cmp r3, #0
it_end:
    beq done
    b done
do_flags:
    ldrb r3, [r1, #1]
    cmp r3, #1
    movs r0, #0
flag_writer:
    beq done
    b done
do_arm:
    adr.w r3, arm_entry
    bx r3
.balign 4
.arm
arm_entry:
    mov r0, #0
    mov r7, #1
    svc #0

.thumb
do_cbz:
    ldrb r3, [r1, #1]
    cmp r4, #0
direct_cbz:
    cbz r3, taken
    b other
do_cbnz:
    ldrb r3, [r1, #1]
    cmp r4, #7
direct_cbnz:
    cbnz r3, taken
    b other
.balign 4
do_wide:
    ldrb r3, [r1, #1]
    cmp r3, #1
    mov.w r2, #0
    cbnz r2, other   /* CB(N)Z preserves flags from the CMP above. */
wide_branch:
    bne.w taken
other:
    movs r0, #10
    b exit_status
taken:
    movs r0, #11
exit_status:
    movs r7, #1
    svc #0
.bss
.balign 4
buffer: .space 64
.section .note.GNU-stack,"",%progbits
