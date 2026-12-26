.include "common.inc"
# WorkerSpinConfig: 00 Enabled, 04 SpinIterations, 08 QueueHead*, 10 QueueTail*, 18 WaitIat, 20 SpinSaves,
#                   28 KernelSleeps, 30 ForceExitSpin, 34 BarrierCalls, 38 SpinTicks (0 = iteration mode)
start:
    movabs r8, SPINCFG
    cmp dword ptr [r8], 0
    je go_sleep
    # Only the owner consumes a ticket. When another ticket is already
    # pending, use the original decrement and retry the queue immediately.
    # Never infer that the worker may park based on this non-atomic hint.
    movabs r9, DISPATCH
    cmp dword ptr [r9+4], 1
    jne normal_spin
    cmp dword ptr [rsi+0x38], 2
    jae go_sleep
normal_spin:
    mov r9, qword ptr [r8+8]
    mov r10, qword ptr [r8+0x10]
    mov r11, qword ptr [r8+0x38]
    test r11, r11
    jnz tsc_mode
    mov ecx, dword ptr [r8+4]
    test ecx, ecx
    jle go_sleep
iter_spin:
    cmp dword ptr [r8+0x30], 0
    jne go_sleep
    mov eax, dword ptr [r9]
    cmp eax, dword ptr [r10]
    jne spin_saved
    cmp byte ptr [rsi+0x34], 0
    jne done
    pause
    dec ecx
    jnz iter_spin
    jmp go_sleep
tsc_mode:
    rdtsc
    shl rdx, 32
    or rax, rdx
    add r11, rax                         # deadline
tsc_spin:
    cmp dword ptr [r8+0x30], 0
    jne go_sleep
    mov eax, dword ptr [r9]
    cmp eax, dword ptr [r10]
    jne spin_saved
    cmp byte ptr [rsi+0x34], 0
    jne done
    pause
    rdtsc
    shl rdx, 32
    or rax, rdx
    cmp rax, r11
    jb tsc_spin
    jmp go_sleep
spin_saved:
    lock inc qword ptr [r8+0x20]
    jmp done
go_sleep:
    mov eax, -1
    lock xadd dword ptr [rsi+0x38], eax
    cmp eax, 1
    jne done
    lock inc qword ptr [r8+0x28]
    mov rcx, qword ptr [rsi+0x40]
    mov edx, -1
    mov rax, qword ptr [r8+0x18]
    call qword ptr [rax]                 # workers park here
    movabs r8, WAKECFG
    cmp dword ptr [r8+0x28], 0
    je done
    cmp dword ptr [r8+0x2C], 0
    jg relay
done:
    jmp qword ptr [rip+0]
    .quad BACK
relay:
u_split:
    cmp byte ptr [rsi+0x34], 0
    jne done
    push rbx
u_push_3:
    push rdi
u_push_7:
    push r12
u_push_12:
    sub rsp, 0x28
u_alloc_40:
    mov r12, r8
relay_token:
    cmp dword ptr [r12], 0
    je relay_end
    cmp dword ptr [r12+0x28], 0
    je relay_end
    mov eax, dword ptr [r12+0x2C]
    test eax, eax
    jle relay_end
    lea ecx, [rax-1]
    lock cmpxchg dword ptr [r12+0x2C], ecx
    jne relay_token
    mov rdi, qword ptr [r12+0x30]
    test rdi, rdi
    jz relay_end
    # Match the caller's prefix of eligible workers. Already running workers
    # and concurrent CAS winners count against the cap, disabled ones do not.
    mov r8d, dword ptr [r12+4]
    xor ebx, ebx
relay_scan:
    test r8d, r8d
    jle relay_token
    cmp ebx, dword ptr [rdi+0x10]
    jae relay_token                      # nobody asleep: token spent
    mov rcx, qword ptr [rdi+8]
    mov rcx, qword ptr [rcx+rbx*8]
    inc ebx
    cmp byte ptr [rcx+0x35], 0
    jne relay_scan
    dec r8d
    cmp dword ptr [rcx+0x38], 0
    jne relay_scan
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [rcx+0x38], edx
    jne relay_scan                       # loser keeps the token without adding a second ticket
    lock inc qword ptr [r12+0x38]
    mov rcx, qword ptr [rcx+0x40]
    mov rax, qword ptr [r12+8]
    call qword ptr [rax]
    jmp relay_token
relay_end:
    add rsp, 0x28
    pop r12
    pop rdi
    pop rbx
    jmp qword ptr [rip+0]
    .quad BACK
