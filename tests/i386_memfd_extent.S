.section .rodata
name:   .asciz "extent"
marker: .byte 0x41

.text
.global _start
_start:
    mov $356, %eax                # memfd_create
    mov $name, %ebx
    xor %ecx, %ecx
    int $0x80
    test %eax, %eax
    js failed
    mov %eax, %edi

    mov $93, %eax                 # ftruncate(fd, file_bytes)
    mov %edi, %ebx
    mov $file_bytes, %ecx
    int $0x80
    test %eax, %eax
    jnz failed

    mov $19, %eax                 # lseek to the last byte, then write it
    mov $(file_bytes - 1), %ecx
    xor %edx, %edx
    int $0x80
    cmp %ecx, %eax
    jne failed
    mov $4, %eax
    mov $marker, %ecx
    mov $1, %edx
    int $0x80
    cmp $1, %eax
    jne failed

    mov $file_bytes, %ecx         # Shared read/write mapping of the whole file
    mov $3, %edx
    xor %ebp, %ebp
    call map_shared
    mov %eax, %ebx
    cmpb $0x41, file_bytes-1(%ebx)
    jne failed
    movb $0x5a, file_bytes-1(%ebx)
    mov $144, %eax                # msync(MS_SYNC)
    mov $4, %edx
    int $0x80
    test %eax, %eax
    jnz failed
    mov $91, %eax                 # munmap
    int $0x80
    test %eax, %eax
    jnz failed

    mov $4096, %ecx               # Remap only the last page, read-only
    mov $1, %edx
    mov $((file_bytes - 1) / 4096), %ebp
    call map_shared
    lea ((file_bytes - 1) % 4096)(%eax), %ecx
    mov $4, %eax
    mov $1, %ebx
    mov $1, %edx
    int $0x80
    cmp $1, %eax
    jne failed
    xor %ebx, %ebx
    jmp exit
failed:
    mov $1, %ebx
exit:
    mov $1, %eax
    int $0x80

map_shared:
    mov $192, %eax                # mmap2, offset in pages
    xor %ebx, %ebx
    mov $1, %esi
    int $0x80
    cmp $-4095, %eax
    jae failed
    ret
.section .note.GNU-stack,"",@progbits
