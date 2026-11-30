/* BIOS boot fixture. Only sector 2 of its private disk is used for the reset check. */
.code16
.section .text
.global _start
_start:
    ljmp $0, $start
start:
    cli
    xorw %ax, %ax
    movw %ax, %ss
    movw $0x7c00, %sp
    movw %ax, %ds
    movw %ax, %es
    sti
    cld
    movb %dl, drive
    movb $2, %ah
    call transfer
    movw $0x8000, %di
    movw $256, %cx
    xorw %ax, %ax
    repe scasw
    jne failed
    movw $clean, %si
    call print
    movl $0x21334654, 0x8000
    movb $3, %ah
    call transfer
    movl $0, 0x8000
    movb $2, %ah
    call transfer
    cmpl $0x21334654, 0x8000
    jne failed
    movw $dirty, %si
    call print
idle:
    hlt
    jmp idle
failed:
    movw $error, %si
    call print
    jmp idle
transfer:
    movb $1, %al
    movw $0x8000, %bx
    movw $2, %cx
    xorb %dh, %dh
    movb drive, %dl
    int $0x13
    jc failed
    ret
print:
    lodsb
    testb %al, %al
    jz printed
    outb %al, $0xe9
    jmp print
printed:
    ret
drive: .byte 0
clean: .asciz "TF3:CLEAN\n"
dirty: .asciz "TF3:WRITE-READBACK\n"
error: .asciz "TF3:ERROR\n"
.org 510
.word 0xaa55
