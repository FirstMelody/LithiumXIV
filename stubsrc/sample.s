.include "common.inc"
# In the existing skeleton worker frame, keep BOTH controller clocks running.
# The original function has already advanced channel 0. Preserve its channel 1 call.
    call qword ptr [rip+clockfn]
    cmp byte ptr [rsp+0x98],0
    je original
    movabs r11,CROWD
    mov r8d,[r11]
    test r8d,r8d
    jz original
    mov rax,[rsp+0xa0]
    mov rdx,rax
    shr rdx,4
    imul edx,edx,0x61c88647
    shr edx,20
    shl edx,5
    lea rdx,[r11+rdx+0x3000]
    cmp [rdx+24],r8d
    jne original
    cmp [rdx],rax
    jne original
    mov rcx,[rax+0xb8]
    cmp [rdx+8],rcx
    jne original
    mov rcx,[rax+0x68]
    cmp [rdx+16],rcx
    jne original
    test r12,r12
    jnz other
    mov [rdx+28],r8d
    jmp skip
other:
    cmp [rdx+28],r8d
    jne original
skip:
    jmp qword ptr [rip]
    .quad SKIP
original:
    jmp qword ptr [rip]
    .quad BACK
clockfn:
    .quad CLOCKFN
