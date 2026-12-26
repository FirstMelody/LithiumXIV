.include "common.inc"
# WakeWorkersConfig: 00 Enabled, 04 Max, 08 SetEventIat, 10 TotalCalls, 18 SetEventCalls, 20 OrigTrampoline,
#                    28 ChainEnabled, 2C ChainPending, 30 QueuePtr, 38 ChainWakes
start:
    movabs rax, SPINCFG
    mov dword ptr [rax+0x30], 0          # ForceExitSpin = 0
    movabs rax, WAKECFG
    cmp dword ptr [rax], 0
    jne go
    jmp qword ptr [rax+0x20]             # disabled: original function (before any push)
go:
    push rbx
u_push_3:
    push rbp
u_push_5:
    push rsi
u_push_6:
    push rdi
u_push_7:
    push r12
u_push_12:
    push r13
u_push_13:
    push r14
u_push_14:
    sub rsp, 0x30
u_alloc_48:
    mov r12, rax
    xor r14d, r14d                       # event of the first sleeper; signalled after the loop
    mov qword ptr [rsp+0x20], r14        # second event, outside SetEvent's shadow space
    mov eax, dword ptr [r12+0x28]
    mov qword ptr [rsp+0x28], rax        # mode, then zero the local relay demand at +2C
    mov rdi, rcx
    inc qword ptr [r12+0x10]
    mov esi, dword ptr [rdi+0x10]
    test esi, esi
    jz done
    mov r13d, dword ptr [r12+4]
    test r13d, r13d
    jle done
    mov qword ptr [r12+0x30], rdi        # queue for relays
    xor ebx, ebx
    xor ebp, ebp                         # active count
loop:
    cmp ebp, r13d
    jge done
    mov rcx, qword ptr [rdi+8]
    mov rcx, qword ptr [rcx+rbx*8]
    cmp byte ptr [rcx+0x35], 0
    jne next
    # DISPATCH: CAS enabled, drain enabled, accepted active bumps (diagnostic).
    # State 1 already has a runnable worker. Publish its second ticket using
    # one locked operation. Failure returns the observed value in eax, as
    # did the previous locked read. A sleeping worker still needs SetEvent.
    movabs r10, DISPATCH
    cmp dword ptr [r10], 1
    jne locked_read
    mov eax, 1
    mov edx, 2
    lock cmpxchg dword ptr [rcx+0x38], edx
    jne observed
    inc qword ptr [r10+8]
    jmp awake
locked_read:
    xor eax, eax
    lock xadd dword ptr [rcx+0x38], eax
observed:
    cmp eax, 2
    jae awake
    test eax, eax
    jnz bump                             # running/spinning: same as original
    test r14, r14                        # sleeping
    jz bump                              # first sleeper: this call signals it
    cmp dword ptr [rsp+0x28], 0
    je bump                              # chain disabled
    cmp dword ptr [rsp+0x28], 2
    jne hand_off
    cmp qword ptr [rsp+0x20], 0
    je bump                              # dual: reserve a second sleeper before starting either
hand_off:
    inc dword ptr [rsp+0x2C]             # no worker ticket has been reserved yet
    inc ebp
    jmp next
bump:
    mov eax, 1
    lock xadd dword ptr [rcx+0x38], eax
    inc ebp
    test eax, eax
    jnz next
    inc qword ptr [r12+0x18]
    mov rcx, qword ptr [rcx+0x40]
    test r14, r14
    jnz additional
    mov r14, rcx                         # deferred: every relay token is published before anyone wakes
    jmp next
additional:
    cmp dword ptr [rsp+0x28], 2
    jne signal_now
    mov qword ptr [rsp+0x20], rcx
    jmp next
signal_now:
    mov rax, qword ptr [r12+8]
    call qword ptr [rax]
    jmp next
awake:
    inc ebp
next:
    inc ebx
    cmp ebx, esi
    jb loop
done:
    test r14, r14
    jz leave
    # Concurrent batches can target the same sleeping workers. Publish the
    # larger outstanding demand once, before releasing either direct wake.
    mov ecx, dword ptr [rsp+0x2C]
    test ecx, ecx
    jz signal_first
    mov eax, dword ptr [r12+0x2C]
publish:
    cmp eax, ecx
    jae signal_first
    lock cmpxchg dword ptr [r12+0x2C], ecx
    jne publish
signal_first:
    mov rcx, r14
    mov rax, qword ptr [r12+8]
    call qword ptr [rax]
    mov rcx, qword ptr [rsp+0x20]
    test rcx, rcx
    jz leave
    mov rax, qword ptr [r12+8]
    call qword ptr [rax]
leave:
    add rsp, 0x30
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
