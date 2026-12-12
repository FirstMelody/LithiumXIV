.include "common.inc"
# CbReuseConfig: 00 Enabled, 04 Stats, 08 &g_allocHolder, 10 expected vtable, 18 SmallHits, 20 Misses, 28 NoOld, 30 LargeHits,
#                38 StashEnabled, 40 stash table (4096 x {buffer, block}), 48 StashPuts, 50 StashTakes, 58 StashEvicts,
#                60 wrapper vtable, 68 offset of the small-block allocator inside the wrapper, 70 VtableMisses
# The global allocator is a counting wrapper whose methods forward to an embedded small-block allocator.
start:
    movabs r8, CBCFG
    cmp dword ptr [r8], 0
    je orig
    mov rdx, qword ptr [rbx+0x88]
    test rdx, rdx
    jz no_old
have_old:
    mov rcx, qword ptr [r8+8]
    mov rcx, qword ptr [rcx]
    test rcx, rcx
    jz orig
    mov rcx, qword ptr [rcx+0x10]        # allocator
    test rcx, rcx
    jz orig
    mov rax, qword ptr [rcx]
    cmp rax, qword ptr [r8+0x60]         # counting wrapper: look at the embedded allocator
    jne 3f
    add rcx, qword ptr [r8+0x68]
    mov rax, qword ptr [rcx]
3:  cmp rax, qword ptr [r8+0x10]
    jne bad_vtable
    mov r9d, edi                         # need = max(count ? count : 1, 16), as the allocator rounds it
    test r9d, r9d
    jnz 1f
    mov r9d, 1
1:  cmp r9d, 16
    jae 2f
    mov r9d, 16
2:  mov r10, rdx                         # same small-block test as the allocator's own free/size
    and r10, -0x400
    mov eax, dword ptr [r10+0x1c]
    cmp dword ptr [rcx+0x130], eax
    jbe large
    lea r11, [rax+rax*2]
    mov rax, qword ptr [rcx+0x110]
    add r11, r11
    mov rax, qword ptr [rax+r11*8+0x10]
    test rax, rax
    jz large
    mov r11, rdx
    sub r11, rax
    cmp r11, 0x4000
    jae large
    cmp r9d, 128                         # small block: reuse only for the identical size class
    ja miss
    mov eax, dword ptr [r10+0x10]
    lea r11d, [r9+7]
    and r11d, -8
    cmp eax, r11d
    jne miss
    cmp dword ptr [r8+4], 0
    je hit
    inc qword ptr [r8+0x18]
hit:
    mov rax, rdx
    jmp qword ptr [rip+0]
    .quad EPILOG
large:
    cmp r9d, 128
    jbe miss
    mov rcx, qword ptr [rcx+0x108]       # backing allocator, as the allocator's own GetSize forwards
    test rcx, rcx
    jz miss
    mov rax, qword ptr [rcx]
    call qword ptr [rax+0x48]
    movabs r8, CBCFG
    mov rdx, qword ptr [rbx+0x88]
    mov r9d, edi
    cmp rax, r9
    jb miss
    lea r10, [r9+r9]
    cmp rax, r10
    ja miss
    cmp dword ptr [r8+4], 0
    je hit
    inc qword ptr [r8+0x30]
    jmp hit
no_old:                                  # the commit stub parked this buffer's last block in the stash?
    cmp dword ptr [r8+0x38], 0
    je no_stash
    mov r9, rbx
    shr r9, 4
    movabs r10, GOLDEN
    imul r9, r10
    shr r9, 52
    shl r9, 4
    add r9, qword ptr [r8+0x40]
    mov rax, qword ptr [r9]
    cmp rax, rbx
    je candidate
    # Search the three peers even after four-way placement is turned
    # off. Blocks placed there before the switch can still be reclaimed.
    cmp dword ptr [r8+0x7c], 0
    je no_stash
    xor r9, 16
    cmp [r9], rbx
    je peer_hit
    xor r9, 48
    cmp [r9], rbx
    je peer_hit
    xor r9, 16
    cmp [r9], rbx
    jne no_stash
peer_hit:
    mov rax, rbx
candidate:
    mov rdx, qword ptr [r9+8]
    test rdx, rdx
    jz no_stash
    mov r11, rbx                         # take {buffer, block} -> {0, 0}
    xor ebx, ebx
    xor ecx, ecx
    lock cmpxchg16b xmmword ptr [r9]
    mov rbx, r11
    jne no_stash
    mov qword ptr [rbx+0x88], rdx        # owned by the buffer again; the checks below reuse or free it
    cmp dword ptr [r8+4], 0
    je have_old
    inc qword ptr [r8+0x50]
    jmp have_old
no_stash:
    cmp dword ptr [r8+4], 0
    je orig
    inc qword ptr [r8+0x28]
    jmp orig
bad_vtable:
    cmp dword ptr [r8+4], 0
    je orig
    inc qword ptr [r8+0x70]
    jmp orig
miss:
    cmp dword ptr [r8+4], 0
    je orig
    inc qword ptr [r8+0x20]
orig:
    mov rdx, qword ptr [rbx+0x88]
    jmp qword ptr [rip+0]
    .quad CONT
