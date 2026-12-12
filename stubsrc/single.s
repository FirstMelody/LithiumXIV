.include "common.inc"
# Single-job branch, queue in RBX. Keep original broadcast fallback and original SetEvent site.
    mov eax,[rbx+0x10]
    xor esi,esi
    movabs r11,SINGLECFG
    cmp dword ptr [r11],0
    je original
    test eax,eax
    jz done
    mov r10,[rbx+8]
    xor edx,edx
    mov r9d,1
    mov rcx,[r10]
    cmp byte ptr [rcx+0x35],0
    jne original
    # A locked operation must precede the read-only scan (queue publication barrier).
    xor eax,eax
    lock cmpxchg [rcx+0x38],r9d
    je signal
next:
    inc edx
    cmp edx,[rbx+0x10]
    jae broadcast
    mov rcx,[r10+rdx*8]
    cmp dword ptr [rcx+0x38],0
    jne next
    cmp byte ptr [rcx+0x35],0
    jne done
    xor eax,eax
    lock cmpxchg [rcx+0x38],r9d
    jne race
signal:
    jmp qword ptr [rip]
    .quad SKIP
race:
    # Worker changed state since scan. Resume original atomic recheck.
    jmp qword ptr [rip]
    .quad RECHECK
broadcast:
    mov eax,[rbx+0x10]
    jmp qword ptr [rip]
    .quad CONT
original:
    jmp qword ptr [rip]
    .quad BACK
done:
    jmp qword ptr [rip]
    .quad EPILOG
