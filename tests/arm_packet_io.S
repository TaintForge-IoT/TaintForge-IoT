/* Linux ARM EABI I/O for the unmodified packet.c regression parser. */
.file "arm_packet_io.S"
.syntax unified
.arch armv7ve
#ifdef __thumb__
.thumb
#define FUNCTION(name) .thumb_func ; name:
#else
.arm
#define FUNCTION(name) name:
#endif
.text
.global _start, read_input, error, put_text, put_uint, put_byte
FUNCTION(_start)
    bl program_main
    mov r7, #1
    svc #0

FUNCTION(read_input)
    mov ip, r7
    mov r0, #0
    ldr r1, =input
    mov r2, #4096
    mov r7, #3
    svc #0
    mov r7, ip
    bx lr

FUNCTION(error)
    push {r4, lr}
    ldr r0, =message
    bl put_text
    mov r0, #2
    pop {r4, pc}

FUNCTION(put_text)
    mov r1, r0
    mov r2, #0
1:  ldrb r3, [r1, r2]
    cmp r3, #0
#ifdef __thumb__
    it ne
#endif
    addne r2, r2, #1
    bne 1b
    b write_stdout

FUNCTION(put_byte)
    push {r0, lr}
    mov r1, sp
    mov r2, #1
    bl write_stdout
    pop {r0, pc}

FUNCTION(put_uint)
    push {r4, lr}
    sub sp, sp, #16
    add r1, sp, #16
    mov r2, #0
    mov r4, #10
2:  udiv ip, r0, r4
    mls r3, ip, r4, r0
    add r3, r3, #'0'
    strb r3, [r1, #-1]!
    add r2, r2, #1
    movs r0, ip
    bne 2b
    bl write_stdout
    add sp, sp, #16
    pop {r4, pc}

FUNCTION(write_stdout)
    mov ip, r7
    mov r7, #4
    mov r0, #1
    svc #0
    mov r7, ip
    bx lr

.data
message: .asciz "ERR\n"
.bss
.balign 4
.global input
input: .space 4096
.section .note.GNU-stack,"",%progbits
