.include "common.inc"
# Skip finish only after the corresponding worker marked this exact skeleton this frame.
    movabs r11,CROWD
    mov r8d,[r11]
    test r8d,r8d
    jz original
    mov rdx,rcx
    shr rdx,4
    imul edx,edx,0x61c88647
    shr edx,20
    shl edx,5
    lea rdx,[r11+rdx+0x3000]
    cmp [rdx+28],r8d
    jne original
    cmp [rdx],rcx
    jne original
    mov rax,[rcx+0xb8]
    cmp [rdx+8],rax
    jne original
    mov rax,[rcx+0x68]
    cmp [rdx+16],rax
    jne original
    mov dword ptr [rdx+28],0
    inc qword ptr [r11+16]
    ret
original:
    mov [rsp+0x18],rbx
    jmp qword ptr [rip]
    .quad BACK
