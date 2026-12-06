/* Linux/i386. Only the child reads stdin, after the parent has exited. */
.section .text
.globl _start
_start:
    mov $20, %eax               /* getpid */
    int $0x80
    mov %eax, %esi
    mov $2, %eax                /* fork */
    int $0x80
    test %eax, %eax
    js bad
    jz child
.ifdef PARENT_OUTPUT
    call reply
.endif
    xor %ebx, %ebx
    jmp done
child:
    mov $64, %eax               /* Wait until reparented. */
    int $0x80
    cmp %esi, %eax
    jne received_parent_exit
    mov $158, %eax              /* sched_yield */
    int $0x80
    jmp child
received_parent_exit:
    xor %ebx, %ebx
    mov $input, %ecx
    mov $5, %edx
    mov $3, %eax
    int $0x80
    cmp $5, %eax
    jne bad
    cmpb $10, input+4
    jne bad
    cmpl $0x474e4950, input      /* PING */
    je success
    cmpl $0x4d524554, input      /* TERM */
    je terminate
    cmpl $0x444c4f48, input      /* HOLD */
    jne bad
hold:
    mov $29, %eax               /* pause */
    int $0x80
    jmp hold
terminate:
    mov $20, %eax
    int $0x80
    mov %eax, %ebx
    mov $15, %ecx               /* SIGTERM */
    mov $37, %eax
    int $0x80
    jmp bad
success:
.ifndef PARENT_OUTPUT
    call reply
.endif
    xor %ebx, %ebx
    jmp done
reply:
    mov $1, %ebx
    mov $response, %ecx
    mov $5, %edx
    mov $4, %eax
    int $0x80
    cmp $5, %eax
    jne bad
    ret
bad:
    mov $7, %ebx
done:
    mov $1, %eax
    int $0x80
.section .rodata
response: .ascii "PONG\n"
.section .bss
input: .skip 5
.section .note.GNU-stack,"",@progbits
