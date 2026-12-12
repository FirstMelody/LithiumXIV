# Both client functions have already loaded source, destination, and 3*N
# vectors. The replaced instruction is a single padding NOP before the loop.
# Keep this a leaf. Only volatile registers are used. The original tail owns
# the pose state bytes and the optional float-slot reset.
.if LOCAL
    .set mode_bit,1
    .set stats_off,64
.else
    .set mode_bit,2
    .set stats_off,128
.endif
    movabs r11,CROWD
    test dword ptr [r11],mode_bit
    jz original_copy
    cmp ecx,24
    jb original_copy
    cmp ecx,768
    ja original_copy
.if LOCAL
    mov r10d,r9d
.else
    # The client already replaced the skeleton pointer in RAX with its count.
    mov r10d,eax
.endif
    cmp r10d,256
    ja original_copy
    vmovd xmm3,r10d
    lea r10d,[r10+r10*2]
    cmp ecx,r10d
    jne original_copy
    shl r10d,4
    # Require disjoint ranges so grouping loads never changes forward-copy
    # behavior. No register needed by the original loop has been changed.
.if LOCAL
    mov r11,rdx
    sub r11,rax
.else
    mov r11,r8
    sub r11,rdx
.endif
    cmp r11,r10
    jb original_copy
    neg r11
    cmp r11,r10
    jb original_copy
    jmp copy_begin
original_copy:
    jmp qword ptr [rip]
    .quad BACK
copy_begin:
    # RAX source, RDX destination, R10D bytes, R11D bones.
    vmovd r11d,xmm3
.if !LOCAL
    mov rax,rdx
    mov rdx,r8
.endif
    movabs rcx,CROWD
    cmp dword ptr [rcx+4],0
    je copy_loop
    lock inc qword ptr [rcx+stats_off]
    lock add qword ptr [rcx+stats_off+8],r11
.p2align 4
copy_loop:
    # Two complete 48-byte transforms. 16-byte alignment is sufficient.
    vmovdqu ymm0,[rax]
    vmovdqu ymm1,[rax+32]
    vmovdqu ymm2,[rax+64]
    vmovdqu [rdx],ymm0
    vmovdqu [rdx+32],ymm1
    vmovdqu [rdx+64],ymm2
    add rax,96
    add rdx,96
    sub r10d,96
    cmp r10d,96
    jae copy_loop
    test r10d,r10d
    jz mark
    vmovdqu ymm0,[rax]
    vmovdqu xmm1,[rax+32]
    vmovdqu [rdx],ymm0
    vmovdqu [rdx+32],xmm1
    add rdx,48
mark:
.if LOCAL
    mov rcx,[r8+0x28]
.else
    mov rcx,[r9+0x28]
.endif
    vbroadcastss ymm0,[rip+dirty]
    xor eax,eax
    lea r10d,[r11-8]
mark8:
    vmovdqu [rcx+rax*4],ymm0
    add eax,8
    cmp eax,r10d
    jbe mark8
    vzeroupper
    cmp eax,r11d
    je complete
mark1:
    mov dword ptr [rcx+rax*4],2
    inc eax
    cmp eax,r11d
    jb mark1
complete:
.if !LOCAL
    mov rax,[r9]
    mov ecx,r11d
    xor r8d,r8d
.endif
    jmp qword ptr [rip]
    .quad EPILOG
.p2align 2
dirty:
    .long 2
