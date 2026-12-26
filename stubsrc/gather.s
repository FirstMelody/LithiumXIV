.include "common.inc"
# Hook the six-byte mov r8d,0x4000 at Gather+70. Earlier pages still
# follow the client's memcpy, link traversal and loop. At the last
# page RDI is the source, RBX the next scratch page, R14 the output,
# R15 the scratch base and R13D the total capacity in bytes.
    cmp rsi,1
    jne client_page
    movabs r11,CROWD
    cmp dword ptr [r11+4],0
    je client_page
    mov eax,r13d
    shr eax,4
    sub eax,[r12+16]
    jbe client_page
    cmp eax,0x100000
    ja client_page
    inc qword ptr [r11+48]
    cmp [r11+56],eax
    jae sized
    mov [r11+56],eax
sized:
    cmp eax,768
    jae copy_last
    # Read a single page directly. For overlap or inconsistent counts,
    # leave both buffers untouched and let the game perform its copies.
    cmp r13d,0x4000
    jne other_pages
    lea rdx,[rdi+0x4000]
    cmp rdx,r14
    jbe direct
    lea rdx,[r14+0x8000]
    cmp rdi,rdx
    jb overlap
direct:
    mov rsi,rdi
    jmp begin_timing
other_pages:
    inc qword ptr [r11+184]
    jmp client_page
overlap:
    inc qword ptr [r11+176]
client_page:
    mov r8d,0x4000
    jmp qword ptr [rip]
    .quad CONT
copy_last:
    mov rsi,rdi
    mov rdi,rbx
    mov ecx,0x800
    rep movsq
    mov rsi,r15
    mov r8,r13
begin_timing:
    # Benchmark windows only. Time successful scans/sorts from the first
    # input read, excluding the client's page gathering and all fallbacks.
    # Keep the start time per call in volatile XMM4.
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
    cmp eax,768
    jb try_ordered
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
    # RSI points to the input page or, for large batches, the gathered copy.
    # A fallback always overwrites the speculative ordered prefix.
    mov r9d,eax
    shl r9d,4
    xor edx,edx
    xor ecx,ecx
ordered:
    movdqu xmm0,[rsi+rdx]
    movd eax,xmm0
    cmp eax,ecx
    jb inversion
    mov ecx,eax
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
    movq r10,xmm4
    test r10,r10
    jz small_leave
    lfence
    rdtsc
    shl rdx,32
    or rax,rdx
    sub rax,r10
    jbe small_leave
    add qword ptr [r11+144],rax
    inc qword ptr [r11+152]
    add qword ptr [r11+160],r9
small_leave:
    jmp qword ptr [rip]
    .quad EPILOG
inversion:
    cmp r9d,768*16
    jae inverted_large
    cmp dword ptr [r11+4],2
    jne other_mode
    cmp r9d,16*16
    jbe tiny_batch
    jmp byte_radix
busy_page:
    inc qword ptr [r11+168]
    jmp retry_page
other_mode:
    inc qword ptr [r11+192]
retry_page:
    mov esi,1
    jmp client_page
inverted_large:
    mov eax,r9d
    shr eax,4
    jmp large_batch
original:
    inc qword ptr [r11+168]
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

# Inverted single-page batches. The ordered scan has copied [0,edx)
# to the destination. Insert only the suffix, after any equal keys.
tiny_batch:
    inc qword ptr [r11+120]
tiny:
    mov r10d,edx
shift_item:
    movdqu xmm1,[r14+r10-16]
    movdqu [r14+r10],xmm1
    sub r10d,16
    jz insert_item
    cmp eax,[r14+r10-16]
    jb shift_item
insert_item:
    movdqu [r14+r10],xmm0
tiny_next:
    add edx,16
    cmp edx,r9d
    jae small_done
    movdqu xmm0,[rsi+rdx]
    movd eax,xmm0
    cmp eax,[r14+rdx-16]
    jb tiny
    movdqu [r14+rdx],xmm0
    jmp tiny_next
small_done:
    shr r9d,4
    mov rax,[rsp+0x58]
    mov [rax],r9d
    inc qword ptr [r11+24]
    add [r11+32],r9
    jmp small_return

# Inverted single pages above 16 records share the histogram lock. On
# contention all original client registers are intact for retry_page.
byte_radix:
    xor eax,eax
    mov ecx,1
    lock cmpxchg [r11+8],ecx
    jne busy_page
    lea r12,[r11+0x1000]
    mov rdi,r12
    cmp r9d,256*16
    jb compact

# Count all four key bytes in one read. Below 256 records the count,
# exclusive prefix and final cursor all fit in an unsigned byte, even
# when every key maps to the same bin. Pack four such lanes into a dword.
# Larger pages keep dword lanes with byte offsets instead of indices.
.macro byte_sort packed
    .if \packed
    inc qword ptr [r11+136]
    mov ecx,128
    # The ordered prefix supplies a reference key. Any bytes constant
    # across the frozen records can skip their scatter entirely.
    mov r8d,[r14]
    xor r10d,r10d
    .else
    inc qword ptr [r11+128]
    mov ecx,512
    .endif
    rep stosq
    xor edx,edx
.Lcount4\@:
    # Freeze each record at the same load that supplies its key. Never
    # scatter from the original page after computing the histogram.
    movdqu xmm0,[rsi+rdx]
    movdqu [r14+rdx],xmm0
    movd eax,xmm0
    .if \packed
    mov ecx,eax
    xor ecx,r8d
    or r10d,ecx
    .endif
    .irp byte,0,1,2,3
    movzx ecx,al
    .if \packed
    inc byte ptr [r12+rcx*4+\byte]
    .else
    shl ecx,4
    add dword ptr [r12+rcx+4*\byte],16
    .endif
    .if \byte < 3
    shr eax,8
    .endif
    .endr
    add edx,16
    cmp edx,r9d
    jb .Lcount4\@
    pxor xmm0,xmm0
    xor edx,edx
.Lsum4\@:
    .if \packed
    movd xmm1,[r12+rdx]
    movd [r12+rdx],xmm0
    paddb xmm0,xmm1
    add edx,4
    cmp edx,1024
    .else
    movdqa xmm1,[r12+rdx]
    movdqa [r12+rdx],xmm0
    paddd xmm0,xmm1
    add edx,16
    cmp edx,4096
    .endif
    jb .Lsum4\@
    # Stable passes alternate between the private buffers.
    mov rsi,r14
    mov rbx,r15
    xor ebp,ebp
.Lbyte_pass\@:
    .if \packed
    test r10b,r10b
    jz .Lnext_byte\@
    .endif
    xor edx,edx
    lea rdi,[rsi+rbp]
    .if \packed
    lea r13,[r12+rbp]
    .else
    lea r13,[r12+rbp*4]
    .endif
.Lbyte_scatter\@:
    movzx eax,byte ptr [rdi+rdx]
    movdqu xmm0,[rsi+rdx]
    .if \packed
    movzx ecx,byte ptr [r13+rax*4]
    inc byte ptr [r13+rax*4]
    shl ecx,4
    .else
    shl eax,4
    mov ecx,[r13+rax]
    add dword ptr [r13+rax],16
    .endif
    movdqu [rbx+rcx],xmm0
    add edx,16
    cmp edx,r9d
    jb .Lbyte_scatter\@
    xchg rsi,rbx
    .if \packed
.Lnext_byte\@:
    shr r10d,8
    .endif
    inc ebp
    cmp ebp,4
    jb .Lbyte_pass\@
    .if \packed
    # An odd number of varying bytes leaves the result in scratch.
    cmp rsi,r14
    je .Lbyte_done\@
    mov rdi,r14
    mov ecx,r9d
    shr ecx,3
    rep movsq
.Lbyte_done\@:
    .endif
    mov dword ptr [r11+8],0
    jmp small_done
.endm
    byte_sort 0
compact:
    byte_sort 1
