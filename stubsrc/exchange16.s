.include "common.inc"
# Windows x64: int Exchange16(aligned address, expected bytes, desired bytes).
# The Single alignment NOP straddles two qwords within one aligned 16-byte span.
    push rbx
u_push_3:
    mov r9,rcx
    mov rax,[rdx]
    mov rdx,[rdx+8]
    mov rbx,[r8]
    mov rcx,[r8+8]
    lock cmpxchg16b [r9]
    sete al
    movzx eax,al
    pop rbx
    ret
