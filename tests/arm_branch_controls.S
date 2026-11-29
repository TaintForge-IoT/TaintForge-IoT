.syntax unified
.arch armv7-a
.arm
.text
.global _start, fixed_reg, fixed_flags, guarded, opaque, stored, indexed, thumb_entry
_start:
    mov r0, #0
    ldr r1, =buffer
    mov r2, #64
    mov r7, #3
    svc #0
    ldrb r4, [r1]
    cmp r4, #1
    beq do_store
    cmp r4, #2
    beq do_thumb
    cmp r4, #3
    beq do_index
    ldrb r3, [r1, #1]
    cmp r3, #'F'
    bne done
    cmp r3, #'F'
guarded:
    bne done
    mov r3, #0
    cmp r3, #0
fixed_reg:
    bne done
    ldrb r3, [r1, #1]
    cmp r3, #'F'
    mov r0, #0
    cmp r0, #0
fixed_flags:
    bne done
    eor r0, r3, #0xff
    cmp r0, #0
opaque:
    bne done
done:
    mov r0, #0
    mov r7, #1
    svc #0

do_store:
    mov r0, #0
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
do_thumb:
    adr r3, thumb_entry + 1
    bx r3
.balign 4
.thumb
.thumb_func
thumb_entry:
    mov.w r0, #0
    movs r7, #1
    svc #0
.bss
.balign 4
buffer: .space 64
.section .note.GNU-stack,"",%progbits
