/* Static i386 fixture for child-owned configuration repair. */
.section .text
.globl _start
_start:
    mov $20, %eax               /* getpid */
    int $0x80
    mov %eax, %esi
    mov $2, %eax                /* fork */
    int $0x80
    test %eax, %eax
    js invalid
    jz child
.ifdef PARENT_OUTPUT
    mov $decoy, %ecx
    call write_reply
.endif
    xor %ebx, %ebx
    jmp done

child:
    mov $64, %eax               /* getppid */
    int $0x80
    cmp %esi, %eax
    jne read_input
    mov $158, %eax              /* sched_yield until the parent exits */
    int $0x80
    jmp child

read_input:
    xor %ebx, %ebx
    mov $reply, %ecx
    mov $4, %edx
    mov $3, %eax                /* read(0, reply, 4) */
    int $0x80
    cmp $4, %eax
    jne invalid
    mov $-100, %ebx             /* AT_FDCWD */
    mov $config_path, %ecx
    xor %edx, %edx              /* O_RDONLY */
    xor %esi, %esi
    mov $295, %eax              /* openat */
    int $0x80
    cmp $-2, %eax               /* ENOENT */
    je missing
    test %eax, %eax
    js invalid

    mov %eax, %ebx
    mov $config_bytes, %ecx
    mov $2, %edx
    mov $3, %eax
    int $0x80
    cmp $2, %eax
    jne invalid
    mov $config_bytes+2, %ecx
    mov $2, %edx
    mov $3, %eax
    int $0x80
    cmp $2, %eax
    jne invalid
    mov $extra, %ecx
    mov $1, %edx
    mov $3, %eax
    int $0x80
    test %eax, %eax             /* four-byte config must end here */
    jne invalid
    mov $6, %eax                /* close */
    int $0x80
    test %eax, %eax
    jne invalid
.ifndef PARENT_OUTPUT
    mov $reply, %ecx
    call write_reply
.endif
    xor %ebx, %ebx
    jmp done

write_reply:
    mov $1, %ebx
    mov $10, %edx
    mov $4, %eax
    int $0x80
    cmp $10, %eax
    jne invalid
    ret

missing:
    mov $10, %ebx
    jmp done
invalid:
    mov $7, %ebx
done:
    mov $1, %eax
    int $0x80

.section .rodata
config_path: .asciz "/etc/device.conf"
.ifdef PARENT_OUTPUT
decoy: .ascii "PING:blue\n"
.endif

.section .data
reply: .space 4
       .ascii ":"
config_bytes: .space 4
              .ascii "\n"
extra: .space 1
.section .note.GNU-stack,"",@progbits
