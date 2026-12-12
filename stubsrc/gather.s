.include "common.inc"
# Context.GatherCommands already copied the linked pages to r15. Substitute a
# stable unsigned sort for the second copy and recursive merges.
# Mode 0 = client, 1 = fixed (2.5.7), 2 = adaptive.
# R14=destination, R15=scratch, R12=context lane, R13D=capacity in bytes.
    movabs r11,CROWD
    cmp dword ptr [r11+4],0
    je original
    mov eax,r13d
    shr eax,4
    sub eax,[r12+16]
    jb original
    inc qword ptr [r11+48]
    cmp [r11+56],eax
    jae sized
    mov [r11+56],eax
sized:
    test eax,eax
    jz original
    cmp eax,768
    jb try_ordered
    cmp eax,0x100000
    ja original
    # Benchmark windows only. Keep a per-call start time in volatile XMM4.
    pxor xmm4,xmm4
    cmp dword ptr [r11+60],0
    je select_mode
    mov r9d,eax
    lfence
    rdtsc
    shl rdx,32
    or rax,rdx
    movq xmm4,rax
    lfence
    mov eax,r9d
select_mode:
    cmp dword ptr [r11+4],2
    je try_ordered
large_batch:
    mov r10d,eax
    xor eax,eax
    mov edx,1
    lock cmpxchg [r11+8],edx
    jne original
    mov rax,[rsp+0x58]
    mov [rax],r10d
    inc qword ptr [r11+24]
    add [r11+32],r10
    shl r10,4
    mov rsi,r15
    mov rbx,r14
    xor ebp,ebp
    lea r12,[r11+0x1000]
    cmp dword ptr [r11+4],2
    je adaptive
pass:
    mov rdi,r12
    mov ecx,1024
    xor eax,eax
    rep stosq
    mov ecx,ebp
    xor edx,edx
count:
    mov eax,[rsi+rdx]
    shr eax,cl
    and eax,2047
    inc dword ptr [r12+rax*4]
    add rdx,16
    cmp rdx,r10
    jb count
    xor edx,edx
    xor r8d,r8d
prefix:
    mov eax,[r12+rdx*4]
    mov [r12+rdx*4],r8d
    add r8d,eax
    inc edx
    cmp edx,2048
    jb prefix
    xor edx,edx
scatter:
    mov eax,[rsi+rdx]
    movdqu xmm0,[rsi+rdx]
    shr eax,cl
    and eax,2047
    mov r8d,[r12+rax*4]
    inc dword ptr [r12+rax*4]
    shl r8,4
    movdqu [rbx+r8],xmm0
    add rdx,16
    cmp rdx,r10
    jb scatter
    xchg rsi,rbx
    add ebp,11
    cmp ebp,33
    jb pass
release:
    mov dword ptr [r11+8],0
large_done:
    movq r9,xmm4
    test r9,r9
    jz large_return
    lfence
    rdtsc
    shl rdx,32
    or rax,rdx
    sub rax,r9
    jbe large_return
    add qword ptr [r11+96],rax
    inc qword ptr [r11+104]
    shr r10,4
    add qword ptr [r11+112],r10
large_return:
    jmp qword ptr [rip]
    .quad EPILOG
try_ordered:
    # Detect complete sorted runs before entering the recursive sort. On inversion
    # the original path overwrites the prefix. R8 must remain the full byte size.
    mov r9d,eax
    shl r9d,4
    xor edx,edx
    xor ecx,ecx
ordered:
    mov eax,[r15+rdx]
    cmp eax,ecx
    jb inversion
    mov ecx,eax
    movdqu xmm0,[r15+rdx]
    movdqu [r14+rdx],xmm0
    add edx,16
    cmp edx,r9d
    jb ordered
    shr r9d,4
    mov rax,[rsp+0x58]
    mov [rax],r9d
    inc qword ptr [r11+40]
    inc qword ptr [r11+24]
    add [r11+32],r9
    cmp r9d,768
    jb small_return
    inc qword ptr [r11+64]
    mov r10,r9
    shl r10,4
    jmp large_done
small_return:
    jmp qword ptr [rip]
    .quad EPILOG
inversion:
    mov eax,r9d
    shr eax,4
    cmp eax,768
    jae large_batch
original:
    mov rcx,r14
    mov rdx,r15
    jmp qword ptr [rip]
    .quad BACK

adaptive:
    # Bits common to every key cannot affect the ordering. Find every bit
    # that differs from the first key, including the already copied prefix.
    inc qword ptr [r11+72]
    mov ecx,[rsi]
    xor edx,edx
    xor r9d,r9d
    mov r8d,r10d
    and r8d,-64
variation4:
    mov eax,[rsi+rdx]
    xor eax,ecx
    or r9d,eax
    mov eax,[rsi+rdx+16]
    xor eax,ecx
    or r9d,eax
    mov eax,[rsi+rdx+32]
    xor eax,ecx
    or r9d,eax
    mov eax,[rsi+rdx+48]
    xor eax,ecx
    or r9d,eax
    cmp r9d,-1
    je next_digit
    add edx,64
    cmp edx,r8d
    jb variation4
    cmp edx,r10d
    je variation_done
variation:
    mov eax,[rsi+rdx]
    xor eax,ecx
    or r9d,eax
    add edx,16
    cmp edx,r10d
    jb variation
variation_done:
    test r9d,r9d
    jz pass
next_digit:
    # Consume a window of up to eleven bits starting at the first variable
    # bit. R9D holds the remaining variation, EBP the absolute bit offset.
    bsf ecx,r9d
    shr r9d,cl
    add ebp,ecx
    mov r13d,r9d
    and r13d,2047
    lea r8d,[r13+4]
    and r8d,-4
    mov ecx,r8d
    shr ecx,1
    mov rdi,r12
    xor eax,eax
    rep stosq
    mov ecx,ebp
    xor edx,edx
histogram:
    mov eax,[rsi+rdx]
    shr eax,cl
    and eax,r13d
    inc dword ptr [r12+rax*4]
    add edx,16
    cmp edx,r10d
    jb histogram
    # Four exclusive prefix sums per iteration. The rounded bin count is
    # 4..2048, fitting the existing aligned 8192-byte histogram.
    pxor xmm2,xmm2
    xor edx,edx
prefix4:
    movdqa xmm0,[r12+rdx*4]
    movdqa xmm3,xmm0
    movdqa xmm1,xmm0
    pslldq xmm1,4
    paddd xmm0,xmm1
    movdqa xmm1,xmm0
    pslldq xmm1,8
    paddd xmm0,xmm1
    paddd xmm0,xmm2
    pshufd xmm2,xmm0,255
    psubd xmm0,xmm3
    movdqa [r12+rdx*4],xmm0
    add edx,4
    cmp edx,r8d
    jb prefix4
    xor edx,edx
place:
    mov eax,[rsi+rdx]
    movdqu xmm0,[rsi+rdx]
    shr eax,cl
    and eax,r13d
    mov r8d,[r12+rax*4]
    inc dword ptr [r12+rax*4]
    shl r8d,4
    movdqu [rbx+r8],xmm0
    add edx,16
    cmp edx,r10d
    jb place
    inc qword ptr [r11+80]
    xchg rsi,rbx
    add ebp,11
    shr r9d,11
    jnz next_digit
    # Exactly two passes leave results in scratch. Copy only valid records.
    cmp rsi,r14
    je release
    inc qword ptr [r11+88]
    mov rdi,r14
    mov rcx,r10
    shr rcx,3
    rep movsq
    jmp release
