.include "common.inc"
# Replaces "mov rdx,[rbx+88h]" at 0x2320F0 in the batch commit 0x232080, right after UpdateSubresource uploaded the
# buffer's staging block. Instead of freeing it under the allocator lock, the block is parked in a 4096-slot stash
# keyed by buffer; Map (cbreuse.s) takes it back. A displaced block is freed exactly like the original.
# rbx = buffer, rbp = 0.
start:
    movabs r8, CBCFG
    cmp dword ptr [r8], 0
    je orig
    cmp dword ptr [r8+0x38], 0
    je orig
    mov rcx, qword ptr [rbx+0x88]
    test rcx, rcx
    jz skip
    mov qword ptr [rbx+0x88], 0
    mov r9, rbx
    shr r9, 4
    movabs r10, GOLDEN
    imul r9, r10
    shr r9, 52
    shl r9, 4
    add r9, qword ptr [r8+0x40]
    # Table is page aligned. XOR only slot bits 4 and 5, so all four
    # candidates share the same 64-byte line, including at table edges.
    # Prefer an existing key even if an earlier slot has become free.
    cmp dword ptr [r8+0x7c], 0
    je selected
    cmp [r9], rbx
    je selected
    mov r10, r9
    xor r10, 16
    cmp [r10], rbx
    je peer
    xor r10, 48
    cmp [r10], rbx
    je peer
    xor r10, 16
    cmp [r10], rbx
    je peer
    cmp dword ptr [r8+0x78], 1
    jne selected
    cmp qword ptr [r9], 0
    je selected
    cmp qword ptr [r10], 0
    je peer
    xor r10, 16
    cmp qword ptr [r10], 0
    je peer
    xor r10, 48
    cmp qword ptr [r10], 0
    jne selected                         # full: replace the original slot
peer:
    mov r9, r10
selected:
    # Speculative key reads never grant ownership. Only the successful
    # 16-byte exchange determines which displaced block must be freed.
    mov rax, qword ptr [r9]
    mov rdx, qword ptr [r9+8]
put:
    lock cmpxchg16b xmmword ptr [r9]     # {rbx = buffer, rcx = block}
    jne put
    cmp dword ptr [r8+4], 0
    je 1f
    inc qword ptr [r8+0x48]
1:  test rdx, rdx
    jz skip
    cmp dword ptr [r8+4], 0
    je 2f
    inc qword ptr [r8+0x58]
2:  jmp qword ptr [rip+0]                # free rdx (displaced block) with the original code
    .quad FREEAT
skip:
    jmp qword ptr [rip+0]
    .quad SKIP
orig:
    mov rdx, qword ptr [rbx+0x88]
    jmp qword ptr [rip+0]
    .quad BACK
