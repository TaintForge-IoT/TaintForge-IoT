/* A retired writer copies a small static ELF with a stale e_entry. The first
 * payload instruction changes a file-backed word, the second changes BSS. */
.syntax unified
.arch armv5te
.arm
.equ IMAGE_BASE, 0x200000
.text
.global _start
_start:
    mov r0, #IMAGE_BASE
    mov r3, #0x32
    bl map_page
    cmp r0, #IMAGE_BASE
    bne fail
    mov r8, r0
    mov r0, #0
    mov r3, #0x22
    bl map_page
    mov r9, r0
    adr r1, copy_words
    ldr r2, writer_size
    bl copy_words
    mov r0, r8
    adr r1, header
    ldr r2, image_size
    blx r9
.if SCENARIO == 1
    str r8, [r8, #(file_end-header)]
.endif
    add r8, r8, #(payload-header)
    mov r0, r9
    mov r1, #4096
    mov r7, #91
    svc #0
    bx r8

map_page:
    mov r1, #4096
    mov r2, #7
    mvn r4, #0
    mov r5, #0
    mov r7, #192
    svc #0
    cmn r0, #4096
    bcs fail
    bx lr
fail:
    mov r0, #77
    mov r7, #1
    svc #0

writer_size:
    .word copy_end-copy_words
image_size:
    .word file_end-header
copy_words:
    ldr r3, [r1], #4
    str r3, [r0], #4
    subs r2, r2, #4
    bne copy_words
    bx lr
copy_end:

header:
    .ascii "\177ELF\001\001\001"
    .zero 9
    .hword 2, 40
    .word 1, 0, 52, 0, 0x05000200
    .hword 52, 32, 1, 0, 0, 0
    .word 1, 0, IMAGE_BASE, IMAGE_BASE, file_end-header
.if SCENARIO == 2
    .word 8192
.elseif SCENARIO == 3
    .word 0x04000004
.else
    .word file_end-header+4
.endif
    .word 7, 4096
payload:
    str sp, [pc, #(marker-payload-8)]
    str sp, [pc, #(file_end-payload-12)]
.if SCENARIO == 4
    /* Unsupported exec attempt after a successful candidate capture. */
    mov r0, #0
    mov r1, #0
    mov r2, #0
    mov r7, #11
    svc #0
.endif
    ldr r0, marker
    cmp r0, #0x5a
    moveq r0, #77
    movne r0, #42
    mov r7, #1
    svc #0
marker:
    .word 0x5a
file_end:
.section .note.GNU-stack,"",%progbits
