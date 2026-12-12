.include "common.inc"
# Replace the original near JLE, before the loop. Disabled mode never re-enters this stub.
    jle empty_pose
    movabs r8,POSECFG
    cmp dword ptr [r8],0
    jne begin_pose
    jmp qword ptr [rip]
    .quad BACK
empty_pose:
    jmp qword ptr [rip]
    .quad SKIP
begin_pose:
    movaps [rsp],xmm6
u_split:
    mov rax,[rcx+0x28]
    mov rdx,[rcx+0x18]
    mov r11,[rcx+8]
    mov r8,[rcx]
    mov r8,[r8+0x18]
    jmp check
.p2align 4
again:
    add r11,48
check:
    test byte ptr [rax+r9*4],2
    jz clean
    movsx r10,word ptr [r8+r9*2]
    cmp r10d,-1
    je root
    lea r10,[r10+r10*2]
    shl r10,4
    add r10,[rcx+0x18]
    # Translation. Keep the original order of all rounding operations.
    vmovaps xmm3,[r11]
    vmovaps xmm2,[r10+16]
    vpermilps xmm5,xmm3,0xc9
    vpermilps xmm0,xmm2,0xc9
    vmulps xmm5,xmm5,xmm2
    vmulps xmm0,xmm0,xmm3
    vmulps xmm1,xmm2,xmm3
    vpermilps xmm6,xmm2,255
    vsubps xmm5,xmm5,xmm0
    vpermilps xmm4,xmm1,0x55
    vpermilps xmm0,xmm1,0
    vaddps xmm4,xmm4,xmm0
    vpermilps xmm1,xmm1,0xaa
    vpermilps xmm5,xmm5,0xc9
    vmulps xmm0,xmm6,xmm6
    vmulps xmm5,xmm5,xmm6
    vaddps xmm4,xmm4,xmm1
    vsubps xmm0,xmm0,[rip+half]
    vmulps xmm4,xmm4,xmm2
    vmulps xmm0,xmm0,xmm3
    vaddps xmm4,xmm4,xmm0
    vaddps xmm4,xmm4,xmm5
    vaddps xmm4,xmm4,xmm4
    vaddps xmm4,xmm4,[r10]
    vmovaps [rdx],xmm4
    # Quaternion. Reuse parent quaternion and its W splat.
    vmovaps xmm1,[r11+16]
    vpermilps xmm0,xmm2,0xc9
    vpermilps xmm3,xmm1,0xc9
    vpermilps xmm5,xmm1,255
    vmulps xmm0,xmm0,xmm1
    vmulps xmm3,xmm3,xmm2
    vmulps xmm4,xmm2,xmm1
    vsubps xmm3,xmm3,xmm0
    vmulps xmm2,xmm2,xmm5
    vmulps xmm5,xmm5,xmm6
    vmulps xmm0,xmm1,xmm6
    vpermilps xmm3,xmm3,0xc9
    vaddps xmm3,xmm3,xmm0
    vpermilps xmm0,xmm4,0
    vaddps xmm3,xmm3,xmm2
    vpermilps xmm1,xmm4,0x55
    vaddps xmm1,xmm1,xmm0
    vpermilps xmm4,xmm4,0xaa
    vaddps xmm1,xmm1,xmm4
    vsubps xmm5,xmm5,xmm1
    vblendps xmm3,xmm3,xmm5,8
    vmovaps [rdx+16],xmm3
    vmovaps xmm0,[r10+32]
    vmulps xmm0,xmm0,[r11+32]
    vmovaps [rdx+32],xmm0
    jmp clear
root:
    vmovaps xmm0,[r11]
    vmovaps xmm1,[r11+16]
    vmovaps xmm2,[r11+32]
    vmovaps [rdx],xmm0
    vmovaps [rdx+16],xmm1
    vmovaps [rdx+32],xmm2
clear:
    and dword ptr [rax+r9*4],-3
advance:
    inc r9
    add rdx,48
    cmp r9,rbx
    jl again
finish:
    jmp qword ptr [rip]
    .quad EPILOG
clean:
    lea r10,[r9+4]
    cmp r10,rbx
    ja advance
    vmovdqu xmm0,[rax+r9*4]
    vptest xmm0,[rip+dirty_bits]
    jnz advance
    mov r9,r10
    add r11,192
    add rdx,192
    cmp r9,rbx
    jl check
    jmp finish
.p2align 4
dirty_bits:
    .long 2,2,2,2
half:
    .float 0.5,0.5,0.5,0.5
