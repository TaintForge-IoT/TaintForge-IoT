/* A retired writer copies a small static ELF with a stale e_entry. The first
 * payload instruction changes a file-backed word, the second changes BSS. */
.syntax unified
.arch armv5te
.arm
.equ IMAGE_BASE, 0x200000
/* Raw Linux thread creation. The worker uses only registers on a separate stack. */
.macro thread_args invalid=0
    mov r0, #0x100                    /* CLONE_VM */
    orr r0, r0, #0x10000             /* CLONE_THREAD */
.if !\invalid
    orr r0, r0, #0xe00               /* FS, FILES, SIGHAND */
    orr r0, r0, #0x40000             /* SYSVSEM */
.endif
    sub r1, sp, #256
    mov r2, #0
    mov r3, #0
    mov r4, #0
    mov r7, #120
.endm
.text
.global _start
_start:
.if SCENARIO == 11
    thread_args
    svc #0
    cmp r0, #0
    blt fail
    bne early_parent
    mov r7, #1
    svc #0
early_parent:
.endif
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
.if SCENARIO == 14
    thread_args                      /* first payload instruction is clone itself */
.endif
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
.if SCENARIO == 14
    svc #0
.else
    str sp, [pc, #(marker-payload-8)]
    str sp, [pc, #(file_end-payload-12)]
.endif
.if SCENARIO == 12
    thread_args 1                    /* EINVAL: QEMU did not create a thread */
    svc #0
    cmn r0, #22
    bne thread_failed
.endif
.if (SCENARIO == 10) || (SCENARIO == 13) || (SCENARIO == 15)
    thread_args
    svc #0
.endif
.if (SCENARIO == 10) || (SCENARIO == 13) || (SCENARIO == 14) || (SCENARIO == 15)
    cmp r0, #0
    blt thread_failed
    bgt main_thread_exit
.if SCENARIO == 13
    mov r7, #11                      /* an unsupported exec attempt in the worker */
    mov r1, #0
    mov r2, #0
    svc #0
.elseif SCENARIO == 15
    mov r7, #432
    add r7, r7, #3                   /* clone3 returns ENOSYS under QEMU 11.0.1 */
    mov r1, #0
    svc #0
    cmn r0, #38
    bne thread_failed
.endif
    mov r0, #42
    mov r7, #248                     /* worker may exit before clone returns */
    svc #0
main_thread_exit:
    mov r0, #42
    mov r7, #1
    svc #0
.endif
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
.if SCENARIO == 11
    mov r7, #248                     /* keep the parent's verdict if the early worker exits last */
.else
    mov r7, #1
.endif
    svc #0
.if SCENARIO >= 10
thread_failed:
    mov r0, #77
    mov r7, #248
    svc #0
.endif
marker:
    .word 0x5a
file_end:
.section .note.GNU-stack,"",%progbits
