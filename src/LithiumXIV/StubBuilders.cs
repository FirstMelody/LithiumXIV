using System;
using System.Runtime.InteropServices;

namespace LithiumXIV;

[StructLayout(LayoutKind.Explicit, Size = 64)]
internal struct WakeWorkersConfig
{
    [FieldOffset(0x00)] public int Enabled;
    [FieldOffset(0x04)] public int MaxActiveWorkers;
    [FieldOffset(0x08)] public ulong SetEventIatAddr;
    [FieldOffset(0x10)] public long TotalCalls;
    [FieldOffset(0x18)] public long SetEventCalls;
    [FieldOffset(0x20)] public ulong OrigTrampoline;
}

[StructLayout(LayoutKind.Explicit, Size = 64)]
internal struct WorkerSpinConfig
{
    [FieldOffset(0x00)] public int Enabled;
    [FieldOffset(0x04)] public int SpinIterations;      // ~4000 pause iterations ≈ 200 us
    [FieldOffset(0x08)] public ulong QueueHeadAddr;      // base + 0x28F89BC
    [FieldOffset(0x10)] public ulong QueueTailAddr;      // base + 0x28F89B8
    [FieldOffset(0x18)] public ulong WaitForSingleIat;   // base + 0x210A688
    [FieldOffset(0x20)] public long SpinSaves;           // avoided kernel sleeps
    [FieldOffset(0x28)] public long KernelSleeps;        // fell through to WaitForSingleObject
    [FieldOffset(0x30)] public int ForceExitSpin;        // 1 while the main thread waits at the idle barrier; reset by WakeWorkers
    [FieldOffset(0x34)] public int BarrierCalls;         // number of barrier Sleep(0) calls observed
}

[StructLayout(LayoutKind.Explicit, Size = 96)]
internal struct NotifierCompactConfig
{
    [FieldOffset(0x00)] public int Enabled;
    [FieldOffset(0x04)] public int Dirty;
    [FieldOffset(0x08)] public ulong HeadPtrAddr;        // base + 0x29009A8
    [FieldOffset(0x10)] public ulong RebuildCallbackPtr; // C# unmanaged delegate to rebuild arrays
    [FieldOffset(0x18)] public ulong ActiveLoop1Ptr;     // contiguous void** for Loop1 (vfunc[2])
    [FieldOffset(0x20)] public int ActiveLoop1Count;
    [FieldOffset(0x28)] public ulong ActiveLoop2Ptr;     // contiguous void** for Loop2 (vfunc[1])
    [FieldOffset(0x30)] public int ActiveLoop2Count;
    [FieldOffset(0x34)] public int TotalListCount;
    [FieldOffset(0x38)] public int Walking;
}

[StructLayout(LayoutKind.Explicit, Size = 64)]
internal struct FontMapConfig
{
    public const int Disabled = 0;
    public const int FullBucket = 1;
    public const int TailOnly = 2;

    [FieldOffset(0x00)] public int Enabled;
    [FieldOffset(0x08)] public ulong HashPrefixTable;
    [FieldOffset(0x10)] public long Hits;
    [FieldOffset(0x18)] public long Misses;
    [FieldOffset(0x20)] public ulong OrigTrampoline;
    [FieldOffset(0x28)] public long ChainHits;
    [FieldOffset(0x30)] public long WideFallbacks;
    [FieldOffset(0x38)] public long WideLookups;
}

/// <summary>
/// Region stubs resume at unchanged instruction boundaries. Published code and configuration stay mapped until
/// process exit because a worker can sleep inside a stub indefinitely. Notifier arrays and the rebuild thunk are
/// used only under the game's notifier lock and are detached under that same lock before release.
/// </summary>
internal static class StubBuilders
{
    /// <summary>
    /// 1A. Native replacement for 0x00610B0(TaskQueue* rcx): cap active/woken worker count.
    /// Also clears ForceExitSpin so workers may spin again for the next batch.
    /// Entered via "jmp rel32" at function entry (rsp % 16 == 8, return address on top).
    /// </summary>
    public static byte[] BuildWakeWorkersStub(ulong cfgAddr, ulong spinCfgAddr)
    {
        var a = new Asm64();

        a.MovImm64(0, spinCfgAddr);
        a.Emit(0xC7, 0x40, 0x30, 0x00, 0x00, 0x00, 0x00); // mov dword ptr [rax + 0x30], 0   (ForceExitSpin = 0)

        a.MovImm64(0, cfgAddr);
        a.Emit(0x83, 0x78, 0x00, 0x00);       // cmp dword ptr [rax], 0
        a.JccRel32(0x84, "fallback");

        // 6 pushes(48) + ret(8) + sub rsp,0x28(40) = 96B (16-aligned + 32B shadow space)
        a.Emit(0x53);                         // push rbx
        a.Emit(0x55);                         // push rbp
        a.Emit(0x56);                         // push rsi
        a.Emit(0x57);                         // push rdi
        a.Emit(0x41, 0x54);                   // push r12
        a.Emit(0x41, 0x55);                   // push r13
        a.Emit(0x48, 0x83, 0xEC, 0x28);       // sub rsp, 0x28

        a.Emit(0x49, 0x89, 0xC4);             // mov r12, rax (cfg)
        a.Emit(0x48, 0x89, 0xCF);             // mov rdi, rcx (TaskQueue*)
        a.Emit(0x49, 0xFF, 0x44, 0x24, 0x10); // inc qword ptr [r12 + 0x10]

        a.Emit(0x8B, 0x77, 0x10);             // mov esi, [rdi + 0x10] (workerCount)
        a.Emit(0x85, 0xF6);                   // test esi, esi
        a.JccRel32(0x8E, "done");

        a.Emit(0x45, 0x8B, 0x6C, 0x24, 0x04); // mov r13d, [r12 + 0x04] (MaxActiveWorkers)
        a.Emit(0x45, 0x85, 0xED);             // test r13d, r13d
        a.JccRel32(0x8E, "done");

        a.Emit(0x31, 0xDB);                   // xor ebx, ebx (i = 0)
        a.Emit(0x31, 0xED);                   // xor ebp, ebp (activeCount = 0)

        a.Label("loop");
        a.Emit(0x44, 0x39, 0xED);             // cmp ebp, r13d
        a.JccRel32(0x8D, "done");

        a.Emit(0x48, 0x8B, 0x4F, 0x08);       // mov rcx, [rdi + 0x08]
        a.Emit(0x48, 0x8B, 0x0C, 0xD9);       // mov rcx, [rcx + rbx*8]
        a.Emit(0x80, 0x79, 0x35, 0x00);       // cmp byte ptr [rcx + 0x35], 0
        a.JccRel32(0x85, "next");

        a.Emit(0x31, 0xC0);                   // xor eax, eax
        a.Emit(0xF0, 0x0F, 0xC1, 0x41, 0x38); // lock xadd [rcx + 0x38], eax
        a.Emit(0x83, 0xF8, 0x02);             // cmp eax, 2
        a.JccRel32(0x83, "already_awake");

        a.Emit(0xB8, 0x01, 0x00, 0x00, 0x00); // mov eax, 1
        a.Emit(0xF0, 0x0F, 0xC1, 0x41, 0x38); // lock xadd [rcx + 0x38], eax
        a.Emit(0xFF, 0xC5);                   // inc ebp
        a.Emit(0x85, 0xC0);                   // test eax, eax
        a.JccRel32(0x85, "next");

        a.Emit(0x49, 0xFF, 0x44, 0x24, 0x18); // inc qword ptr [r12 + 0x18] (SetEventCalls++)
        a.Emit(0x48, 0x8B, 0x49, 0x40);       // mov rcx, [rcx + 0x40]
        a.Emit(0x49, 0x8B, 0x44, 0x24, 0x08); // mov rax, [r12 + 0x08]
        a.Emit(0xFF, 0x10);                   // call qword ptr [rax]
        a.JmpRel32("next");

        a.Label("already_awake");
        a.Emit(0xFF, 0xC5);                   // inc ebp

        a.Label("next");
        a.Emit(0xFF, 0xC3);                   // inc ebx
        a.Emit(0x39, 0xF3);                   // cmp ebx, esi
        a.JccRel32(0x82, "loop");

        a.Label("done");
        a.Emit(0x48, 0x83, 0xC4, 0x28);
        a.Emit(0x41, 0x5D);
        a.Emit(0x41, 0x5C);
        a.Emit(0x5F);
        a.Emit(0x5E);
        a.Emit(0x5D);
        a.Emit(0x5B);
        a.Emit(0xC3);

        a.Label("fallback");
        a.Emit(0xFF, 0x60, 0x20);             // jmp qword ptr [rax + 0x20] (trampoline: stolen first instruction + jmp func+5)

        return a.FinalizeBytes();
    }

    /// <summary>
    /// 1B. Replacement for the 30-byte worker sleep sequence 0x0060230..0x006024E.
    /// Entered via "jmp rel32" at the region start (rsp is call-aligned, shadow space owned by the enclosing function).
    /// Entry: rsi = Worker*. Finishes with jmp backAddr (0x006024E) -- valid in both patched and original code.
    /// </summary>
    public static byte[] BuildWorkerSpinStub(ulong cfgAddr, ulong backAddr)
    {
        var a = new Asm64();

        a.MovImm64(8, cfgAddr);               // mov r8, cfgAddr

        // Check Enabled & SpinIterations > 0
        a.Emit(0x41, 0x83, 0x38, 0x00);       // cmp dword ptr [r8], 0
        a.JccRel32(0x84, "go_sleep");
        a.Emit(0x41, 0x8B, 0x48, 0x04);       // mov ecx, [r8 + 0x04] (SpinIterations)
        a.Emit(0x85, 0xC9);                   // test ecx, ecx
        a.JccRel32(0x8E, "go_sleep");

        a.Emit(0x4D, 0x8B, 0x48, 0x08);       // mov r9,  [r8 + 0x08] (QueueHeadAddr)
        a.Emit(0x4D, 0x8B, 0x50, 0x10);       // mov r10, [r8 + 0x10] (QueueTailAddr)

        a.Label("spin");
        // If the main thread is waiting at the idle barrier -> stop spinning immediately so [worker+0x38] drops to 0
        a.Emit(0x41, 0x83, 0x78, 0x30, 0x00); // cmp dword ptr [r8 + 0x30], 0
        a.JccRel32(0x85, "go_sleep");         // jne go_sleep
        // If head != tail -> new task arrived! Continue without sleeping
        a.Emit(0x41, 0x8B, 0x01);             // mov eax, [r9]  (head)
        a.Emit(0x41, 0x3B, 0x02);             // cmp eax, [r10] (tail)
        a.JccRel32(0x85, "spin_saved");       // jne spin_saved
        // If worker exit flag [rsi+0x34] != 0 -> leave
        a.Emit(0x80, 0x7E, 0x34, 0x00);       // cmp byte ptr [rsi + 0x34], 0
        a.JccRel32(0x85, "done");             // jne done
        a.Emit(0xF3, 0x90);                   // pause
        a.Emit(0xFF, 0xC9);                   // dec ecx
        a.JccRel32(0x85, "spin");             // jne spin
        a.JmpRel32("go_sleep");

        a.Label("spin_saved");
        a.Emit(0xF0, 0x49, 0xFF, 0x40, 0x20); // lock inc qword ptr [r8 + 0x20] (SpinSaves++)
        a.JmpRel32("done");

        // Original sleep sequence: lock xadd [rsi+38h], -1; cmp eax, 1; jne done; WaitForSingleObject([rsi+40h], -1)
        a.Label("go_sleep");
        a.Emit(0xB8, 0xFF, 0xFF, 0xFF, 0xFF); // mov eax, -1
        a.Emit(0xF0, 0x0F, 0xC1, 0x46, 0x38); // lock xadd [rsi + 0x38], eax
        a.Emit(0x83, 0xF8, 0x01);             // cmp eax, 1
        a.JccRel32(0x85, "done");             // jne done
        a.Emit(0xF0, 0x49, 0xFF, 0x40, 0x28); // lock inc qword ptr [r8 + 0x28] (KernelSleeps++)
        a.Emit(0x48, 0x8B, 0x4E, 0x40);       // mov rcx, [rsi + 0x40] (wakeEvent)
        a.Emit(0xBA, 0xFF, 0xFF, 0xFF, 0xFF); // mov edx, -1 (INFINITE)
        a.Emit(0x49, 0x8B, 0x40, 0x18);       // mov rax, [r8 + 0x18] (WaitForSingleIat)
        a.Emit(0xFF, 0x10);                   // call qword ptr [rax]   <- worker threads park HERE; return address is inside this stub

        a.Label("done");
        a.JmpAbs(backAddr);                   // back to the original code, never touches cfg after the wait

        return a.FinalizeBytes();
    }

    /// <summary>
    /// 1C. Replaces the CALL target of "call Sleep0" at 0x00617F8 inside the WaitAllWorkersIdle loop.
    /// Tells spinning workers to go to sleep right now (so the idle barrier is released in ~1us instead of up to 200us),
    /// then tail-jumps to the original Sleep(0) wrapper. The return address (0x00617FD) is untouched.
    /// </summary>
    public static byte[] BuildBarrierSleepStub(ulong spinCfgAddr, ulong sleepZeroFn)
    {
        var a = new Asm64();
        a.MovImm64(0, spinCfgAddr);
        a.Emit(0xC7, 0x40, 0x30, 0x01, 0x00, 0x00, 0x00); // mov dword ptr [rax + 0x30], 1  (ForceExitSpin = 1)
        a.Emit(0xFF, 0x40, 0x34);                         // inc dword ptr [rax + 0x34]    (BarrierCalls++)
        a.MovImm64(0, sleepZeroFn);
        a.Emit(0xFF, 0xE0);                               // jmp rax
        return a.FinalizeBytes();
    }

    public static byte[] BuildNotifierInsertExitStub(ulong cfgAddr, ulong leaveCriticalSectionIat)
    {
        var a = new Asm64();
        a.MovImm64(0, cfgAddr);
        a.Emit(0xC7, 0x40, 0x04, 0x01, 0x00, 0x00, 0x00); // mov [rax+4],1 (Dirty) inside the lock
        a.MovImm64(0, leaveCriticalSectionIat);
        a.Emit(0xFF, 0x20);                                 // original tail jump, rcx is the lock
        return a.FinalizeBytes();
    }

    public static byte[] BuildNotifierRemoveExitStub(ulong cfgAddr, ulong lockAddr, ulong backAddr)
    {
        var a = new Asm64();
        a.MovImm64(0, cfgAddr);
        a.Emit(0xC7, 0x40, 0x04, 0x01, 0x00, 0x00, 0x00); // mov [rax+4],1 (Dirty) inside the lock
        a.MovImm64(1, lockAddr);                            // reproduce lea rcx,[notifier lock]
        a.JmpAbs(backAddr);
        return a.FinalizeBytes();
    }

    /// <summary>
    /// 2. Active-Only Compact Array traversal replacing 0x0226E88 (isLoop1=true, vfunc[2] at +0x10, back=0x0226EA6)
    ///    and 0x02272A2 (isLoop1=false, vfunc[1] at +0x08, back=0x02272C2).
    ///    When Enabled==1: rebuilds compact arrays only when Dirty!=0, then walks ONLY dynamic nodes!
    ///    When Enabled==0: walks the original linked list (clean A/B baseline).
    ///    Entered via "jmp rel32" (rsp is call-aligned); ends with jmp backAddr (rbx == 0 like the original loop).
    /// </summary>
    public static byte[] BuildNotifierCompactStub(ulong cfgAddr, bool isLoop1, ulong backAddr)
    {
        var a = new Asm64();
        byte vfuncOff = isLoop1 ? (byte)0x10 : (byte)0x08;
        byte arrPtrOff = isLoop1 ? (byte)0x18 : (byte)0x28;
        byte arrCntOff = isLoop1 ? (byte)0x20 : (byte)0x30;

        // 4 pushes + 32 bytes of shadow space preserve the call-site alignment.
        a.Emit(0x56);                         // push rsi
        a.Emit(0x57);                         // push rdi
        a.Emit(0x41, 0x54);                   // push r12
        a.Emit(0x41, 0x55);                   // push r13
        a.Emit(0x48, 0x83, 0xEC, 0x20);       // sub rsp, 0x20

        a.MovImm64(12, cfgAddr);              // mov r12, cfgAddr
        a.Emit(0x41, 0x83, 0x3C, 0x24, 0x00); // cmp dword ptr [r12], 0 (Enabled?)
        a.JccRel32(0x84, "orig_walk");
        a.Emit(0x41, 0x83, 0x7C, 0x24, 0x38, 0x00); // cmp [r12+38h],0 (Walking?)
        a.JccRel32(0x85, "orig_walk");          // a recursive walk must leave the outer snapshot alone

        // If Dirty != 0, invoke C# rebuild callback (we already hold g_NotifierLock!)
        a.Emit(0x41, 0x83, 0x7C, 0x24, 0x04, 0x00); // cmp dword ptr [r12 + 0x04], 0
        a.JccRel32(0x84, "walk_compact");
        a.Emit(0x49, 0x8B, 0x44, 0x24, 0x10); // mov rax, [r12 + 0x10] (RebuildCallbackPtr)
        a.Emit(0xFF, 0xD0);                   // call rax

        a.Label("walk_compact");
        a.Emit(0x41, 0x8B, 0x7C, 0x24, arrCntOff); // mov edi, [r12 + arrCntOff]
        a.Emit(0x85, 0xFF);                   // test edi, edi
        a.JccRel32(0x88, "orig_walk");         // negative count means the full list is required
        a.JccRel32(0x84, "done");
        a.Emit(0x49, 0x8B, 0x74, 0x24, arrPtrOff); // mov rsi, [r12 + arrPtrOff]
        a.Emit(0x41, 0xC7, 0x44, 0x24, 0x38, 0x01, 0x00, 0x00, 0x00); // Walking = 1

        // Tight linear array walk: for (rsi .. rsi + rdi*8): call node->vtable[vfuncOff](node)
        a.Emit(0x31, 0xDB);                   // xor ebx, ebx (index = 0)
        a.Label("compact_loop");
        a.Emit(0x4C, 0x8B, 0x2C, 0xDE);       // mov r13, [rsi + rbx*8] (current node)
        a.Emit(0x4C, 0x89, 0xE9);             // mov rcx, r13
        a.Emit(0x48, 0x8B, 0x01);             // mov rax, [rcx]
        a.Emit(0xFF, 0x50, vfuncOff);         // call qword ptr [rax + vfuncOff]
        a.Emit(0x41, 0x83, 0x7C, 0x24, 0x04, 0x00); // cmp [r12+4],0 (Dirty?)
        a.JccRel32(0x85, "resume_list");        // the next saved node may have been removed by this vfunc
        a.Emit(0xFF, 0xC3);                   // inc ebx
        a.Emit(0x39, 0xFB);                   // cmp ebx, edi
        a.JccRel32(0x82, "compact_loop");     // jb compact_loop
        a.Emit(0x41, 0xC7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x00); // Walking = 0
        a.JmpRel32("done");

        a.Label("resume_list");
        a.Emit(0x41, 0xC7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x00); // Walking = 0
        a.Emit(0x49, 0x8B, 0x5D, 0x10);       // mov rbx,[r13+10h], same next link as original
        a.JmpRel32("check_node");

        // Original linked-list walk (clean baseline when Disabled!)
        a.Label("orig_walk");
        a.Emit(0x49, 0x8B, 0x44, 0x24, 0x08); // mov rax, [r12 + 0x08] (HeadPtrAddr)
        a.Emit(0x48, 0x8B, 0x18);             // mov rbx, [rax]
        a.Label("check_node");
        a.Emit(0x48, 0x85, 0xDB);             // test rbx, rbx
        a.JccRel32(0x84, "done");
        a.Label("orig_loop");
        a.Emit(0x48, 0x8B, 0x03);             // mov rax, [rbx]
        a.Emit(0x48, 0x89, 0xD9);             // mov rcx, rbx
        a.Emit(0xFF, 0x50, vfuncOff);         // call qword ptr [rax + vfuncOff]
        a.Emit(0x48, 0x8B, 0x5B, 0x10);       // mov rbx, [rbx + 0x10]
        a.Emit(0x48, 0x85, 0xDB);             // test rbx, rbx
        a.JccRel32(0x85, "orig_loop");

        a.Label("done");
        a.Emit(0x31, 0xDB);                   // xor ebx, ebx (match post-condition)
        a.Emit(0x48, 0x83, 0xC4, 0x20);       // add rsp, 0x20
        a.Emit(0x41, 0x5D);                   // pop r13
        a.Emit(0x41, 0x5C);                   // pop r12
        a.Emit(0x5F);                         // pop rdi
        a.Emit(0x5E);                         // pop rsi
        a.JmpAbs(backAddr);

        return a.FinalizeBytes();
    }

    private const ulong FnvOffset = 0xCBF29CE484222325;
    private const ulong FnvPrime = 0x100000001B3;

    public static byte[] BuildFontHashPrefixTable()
    {
        var table = new byte[256 * sizeof(ulong)];
        for (uint i = 0; i < 256; i++)
            BitConverter.GetBytes(unchecked((FnvOffset ^ i) * FnvPrime)).CopyTo(table, (int)i * sizeof(ulong));
        return table;
    }

    /// <summary>
    /// Fast path for 32-bit keys already present in FontMapFind's selected bucket.
    /// Reads the real map on every call so erasure, rehash, and address reuse cannot leave stale cached nodes.
    /// </summary>
    public static byte[] BuildFontMapStub(ulong cfgAddr)
    {
        var a = new Asm64();
        a.MovImm64(0, cfgAddr);
        a.Emit(0x83, 0x38, 0x00);                   // cmp dword ptr [rax],0 (Enabled)
        a.JccRel32(0x84, "fallback");

        a.Emit(0x45, 0x8B, 0x08);                   // mov r9d,[r8] (key)
        a.Emit(0x41, 0x81, 0xF9, 0xFF, 0xFF, 0x00, 0x00); // cmp r9d,0FFFFh
        a.JccRel32(0x87, "wide_hash");
        a.Emit(0x45, 0x0F, 0xB6, 0xD1);             // movzx r10d,r9b (first byte)
        a.Emit(0x4C, 0x8B, 0x58, 0x08);             // mov r11,[rax+8] (hash prefix table)
        a.Emit(0x4F, 0x8B, 0x14, 0xD3);             // mov r10,[r11+r10*8]
        a.Emit(0x45, 0x89, 0xCB);                   // mov r11d,r9d
        a.Emit(0x41, 0xC1, 0xEB, 0x08);             // shr r11d,8 (second byte)
        a.Emit(0x4D, 0x31, 0xDA);                   // xor r10,r11
        a.MovImm64(11, unchecked(FnvPrime * FnvPrime * FnvPrime));
        a.Emit(0x4D, 0x0F, 0xAF, 0xD3);             // imul r10,r11 (second byte and two trailing zeros)

        a.Label("lookup_bucket");
        a.Emit(0x4C, 0x23, 0x51, 0x30);             // and r10,[rcx+30h] (bucket mask)
        a.Emit(0x4D, 0x01, 0xD2);                   // add r10,r10
        a.Emit(0x4C, 0x8B, 0x59, 0x18);             // mov r11,[rcx+18h] (buckets)
        a.Emit(0x4F, 0x8B, 0x5C, 0xD3, 0x08);       // mov r11,[r11+r10*8+8] (bucket tail)
        a.Emit(0x4C, 0x3B, 0x59, 0x08);             // cmp r11,[rcx+8] (end sentinel)
        a.JccRel32(0x84, "miss");
        a.Emit(0x45, 0x3B, 0x4B, 0x10);             // cmp r9d,[r11+10h] (key in the current live node)
        a.JccRel32(0x85, "bucket_chain");

        a.Label("hit");
        a.Emit(0x48, 0xFF, 0x40, 0x10);             // inc qword ptr [rax+10h] (Hits)
        a.Emit(0x4C, 0x89, 0x1A);                   // mov [rdx],r11
        a.Emit(0xC6, 0x42, 0x08, 0x00);             // mov byte ptr [rdx+8],0 (already present)
        a.Emit(0x48, 0x89, 0xD0);                   // mov rax,rdx
        a.Emit(0xC3);                               // ret

        a.Label("wide_hash");
        a.Emit(0x48, 0xFF, 0x40, 0x38);             // inc qword ptr [rax+38h] (WideLookups)
        a.Emit(0x83, 0x38, FontMapConfig.FullBucket);
        a.JccRel32(0x85, "miss");                    // v2.3 behavior for A/B
        a.Emit(0x45, 0x0F, 0xB6, 0xD1);             // movzx r10d,r9b (first byte)
        a.Emit(0x4C, 0x8B, 0x58, 0x08);             // mov r11,[rax+8] (hash prefix table)
        a.Emit(0x4F, 0x8B, 0x14, 0xD3);             // mov r10,[r11+r10*8]
        a.MovImm64(0, FnvPrime);
        for (byte offset = 1; offset <= 3; offset++)
        {
            a.Emit(0x45, 0x0F, 0xB6, 0x58, offset); // movzx r11d,byte ptr [r8+offset]
            a.Emit(0x4D, 0x31, 0xDA);               // xor r10,r11
            a.Emit(0x4C, 0x0F, 0xAF, 0xD0);         // imul r10,rax
        }
        a.MovImm64(0, cfgAddr);
        a.JmpRel32("lookup_bucket");

        a.Label("bucket_chain");
        a.Emit(0x83, 0x38, FontMapConfig.FullBucket); // cmp dword ptr [rax], FullBucket
        a.JccRel32(0x85, "miss");                    // tail-only A/B mode or disabled during this call
        a.Emit(0x48, 0x8B, 0x41, 0x18);             // mov rax,[rcx+18h] (buckets)
        a.Emit(0x4E, 0x8B, 0x14, 0xD0);             // mov r10,[rax+r10*8] (this bucket's head)

        a.Label("previous");
        a.Emit(0x4D, 0x39, 0xD3);                   // cmp r11,r10 (do not follow the head's link outside the bucket)
        a.JccRel32(0x84, "chain_miss");
        a.Emit(0x4D, 0x8B, 0x5B, 0x08);             // mov r11,[r11+8] (previous live node)
        a.Emit(0x45, 0x3B, 0x4B, 0x10);             // cmp r9d,[r11+10h]
        a.JccRel32(0x85, "previous");
        a.MovImm64(0, cfgAddr);
        a.Emit(0x48, 0xFF, 0x40, 0x28);             // inc qword ptr [rax+28h] (ChainHits)
        a.JmpRel32("hit");

        a.Label("chain_miss");
        a.MovImm64(0, cfgAddr);
        a.JmpRel32("miss");

        a.Label("miss");
        a.Emit(0x48, 0xFF, 0x40, 0x18);             // inc qword ptr [rax+18h] (Misses)
        a.Emit(0x41, 0x81, 0xF9, 0xFF, 0xFF, 0x00, 0x00); // cmp r9d,0FFFFh
        a.JccRel32(0x86, "fallback");
        a.Emit(0x48, 0xFF, 0x40, 0x30);             // inc qword ptr [rax+30h] (WideFallbacks)
        a.Label("fallback");
        a.Emit(0xFF, 0x60, 0x20);                   // jmp qword ptr [rax+20h] (original trampoline)
        return a.FinalizeBytes();
    }
}
