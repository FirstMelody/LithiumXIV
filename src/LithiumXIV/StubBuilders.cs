using System;
using System.Linq;
using System.Runtime.InteropServices;

namespace LithiumXIV;

[StructLayout(LayoutKind.Explicit, Size = 64)]
internal struct WakeWorkersConfig
{
    [FieldOffset(0x00)] public int Enabled;
    [FieldOffset(0x04)] public int MaxActiveWorkers;
    [FieldOffset(0x08)] public ulong SetEventIatAddr;
    [FieldOffset(0x10)] public long TotalCalls;
    [FieldOffset(0x18)] public long SetEventCalls;      // SetEvent issued by the waking thread itself
    [FieldOffset(0x20)] public ulong OrigTrampoline;
    [FieldOffset(0x28)] public int ChainEnabled;         // 0 direct, 1 single relay, 2 dual relay
    [FieldOffset(0x2C)] public int ChainPending;         // sleepers handed to the woken worker
    [FieldOffset(0x30)] public ulong QueuePtr;           // TaskQueue* of the last wake, scanned by relays
    [FieldOffset(0x38)] public long ChainWakes;          // SetEvent issued by woken workers
}

[StructLayout(LayoutKind.Explicit, Size = 64)]
internal struct WorkerSpinConfig
{
    [FieldOffset(0x00)] public int Enabled;
    [FieldOffset(0x04)] public int SpinIterations;      // pause iterations when SpinTicks == 0
    [FieldOffset(0x08)] public ulong QueueHeadAddr;      // base + 0x28F89BC
    [FieldOffset(0x10)] public ulong QueueTailAddr;      // base + 0x28F89B8
    [FieldOffset(0x18)] public ulong WaitForSingleIat;   // base + 0x210A688
    [FieldOffset(0x20)] public long SpinSaves;           // avoided kernel sleeps
    [FieldOffset(0x28)] public long KernelSleeps;        // fell through to WaitForSingleObject
    [FieldOffset(0x30)] public int ForceExitSpin;        // 1 while the main thread waits at the idle barrier; reset by WakeWorkers
    [FieldOffset(0x34)] public int BarrierCalls;         // number of barrier Sleep(0) calls observed
    [FieldOffset(0x38)] public ulong SpinTicks;          // TSC ticks to spin (wall-clock spin); 0 = iteration mode
}

/// <summary>Per-draw staging buffer reuse in 0x21DA50 / 0x232080 (free + alloc under one global allocator lock).</summary>
[StructLayout(LayoutKind.Explicit, Size = 128)]
internal struct CbReuseConfig
{
    [FieldOffset(0x00)] public int Enabled;
    [FieldOffset(0x04)] public int Stats;
    [FieldOffset(0x08)] public ulong AllocHolderAddr;    // base + 0x28FE958 (object whose +0x10 is the allocator)
    [FieldOffset(0x10)] public ulong ExpectedVtable;     // base + 0x2153BB8 (small-block allocator)
    [FieldOffset(0x18)] public long SmallHits;
    [FieldOffset(0x20)] public long Misses;
    [FieldOffset(0x28)] public long NoOld;
    [FieldOffset(0x30)] public long LargeHits;
    [FieldOffset(0x38)] public int StashEnabled;         // commit parks uploaded blocks, Map takes them back
    [FieldOffset(0x40)] public ulong StashTable;         // StashSlots x {buffer, block}, 16-byte aligned
    [FieldOffset(0x48)] public long StashPuts;
    [FieldOffset(0x50)] public long StashTakes;
    [FieldOffset(0x58)] public long StashEvicts;
    [FieldOffset(0x60)] public ulong WrapperVtable;      // base + 0x2153C58 (counting wrapper the holder actually points to)
    [FieldOffset(0x68)] public ulong WrapperInner;       // offset of the small-block allocator inside the wrapper (0x90)
    [FieldOffset(0x70)] public long VtableMisses;

    [FieldOffset(0x78)] public int FourWay; // allow placement in adjacent slots on collision
    [FieldOffset(0x7C)] public int SearchPeers; // sticky so switching back can drain parked blocks
    public const int StashSlots = 4096;                  // fixed by the stubs' hash (>> 52)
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
    [FieldOffset(0x40)] public long RebuildCount;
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
    public static byte[] Single(ulong cfg, ulong start) => Fill(GeneratedStubs.Single,
        (GeneratedStubs.Single_SingleCfg,cfg), (GeneratedStubs.Single_Skip,start + 0xC9),
        (GeneratedStubs.Single_Recheck,start + 0xB1), (GeneratedStubs.Single_Cont,start + 0x35),
        (GeneratedStubs.Single_Back,start + 0x16), (GeneratedStubs.Single_Epilog,start + 0x80));

    public static byte[] Pose(ulong cfg, ulong start) => Fill(GeneratedStubs.Pose,
        (GeneratedStubs.Pose_PoseCfg,cfg), (GeneratedStubs.Pose_Epilog,start + 0x1A4),
        (GeneratedStubs.Pose_Back,start + 0x26), (GeneratedStubs.Pose_Skip,start + 0x1A8));

    public static byte[] LocalCopy(ulong cfg, ulong start) => Fill(GeneratedStubs.LocalCopy,
        (GeneratedStubs.LocalCopy_Crowd,cfg), (GeneratedStubs.LocalCopy_Crowd2,cfg),
        (GeneratedStubs.LocalCopy_Back,start + 0x20), (GeneratedStubs.LocalCopy_Epilog,start + 0x53));

    public static byte[] BindCopy(ulong cfg, ulong start) => Fill(GeneratedStubs.BindCopy,
        (GeneratedStubs.BindCopy_Crowd,cfg), (GeneratedStubs.BindCopy_Crowd2,cfg),
        (GeneratedStubs.BindCopy_Back,start + 0x20), (GeneratedStubs.BindCopy_Epilog,start + 0x60));

    public static byte[] Sample(ulong cfg, ulong start, ulong clock) => Fill(GeneratedStubs.Sample,
        (GeneratedStubs.Sample_Crowd,cfg),(GeneratedStubs.Sample_ClockFn,clock),
        (GeneratedStubs.Sample_Skip,start + 0x291),(GeneratedStubs.Sample_Back,start + 0xB6));
    public static byte[] Finish(ulong cfg, ulong start) => Fill(GeneratedStubs.Finish,
        (GeneratedStubs.Finish_Crowd,cfg),(GeneratedStubs.Finish_Back,start + 0x5));
    public static byte[] Gather(ulong cfg, ulong start) => Fill(GeneratedStubs.Gather,
        (GeneratedStubs.Gather_Crowd,cfg),(GeneratedStubs.Gather_Epilog,start + 0x1F5),(GeneratedStubs.Gather_Epilog2,start + 0x1F5),
        (GeneratedStubs.Gather_Cont,start + 0x76), (GeneratedStubs.Gather_Back,start + 0x9E));

    private static byte[] Fill(byte[] template, params (int Offset, ulong Value)[] holes)
    {
        var code = (byte[])template.Clone();
        foreach (var (off, val) in holes)
        {
            if (BitConverter.ToUInt64(code, off) >> 16 != 0x5A5A5A5A5A5AUL)
                throw new InvalidOperationException($"stub template hole 0x{off:X} is not a placeholder");
            BitConverter.GetBytes(val).CopyTo(code, off);
        }
        return code;
    }

    public static (byte Offset, byte Op, byte Info)[] ShiftUnwind((byte Offset, byte Op, byte Info)[] codes, int by) =>
        codes.Select(c => (checked((byte)(c.Offset - by)), c.Op, c.Info)).ToArray();

    /// <summary>
    /// 1A. Replacement for 0x00610B0(TaskQueue* rcx) (gen: wake.s). Caps active workers at MaxActiveWorkers and, with
    /// ChainEnabled, signals up to one or two sleepers itself; further sleepers are counted in ChainPending and
    /// woken by resumed workers. Disabled: jumps to the original before any push.
    /// </summary>
    public static byte[] BuildWakeWorkersStub(ulong cfgAddr, ulong spinCfgAddr, ulong dispatch) =>
        Fill(GeneratedStubs.Wake, (GeneratedStubs.Wake_Dispatch, dispatch), (GeneratedStubs.Wake_WakeCfg, cfgAddr), (GeneratedStubs.Wake_SpinCfg, spinCfgAddr));

    /// <summary>
    /// 1B. Replacement for the 30-byte worker sleep sequence 0x0060230..0x006024E (gen: spin.s). rsi = Worker*.
    /// Spins for SpinTicks TSC ticks (or SpinIterations pauses), then sleeps exactly like the original; after the
    /// wait returns it relays pending wakes (see 1A). Finishes with jmp backAddr (0x006024E).
    /// </summary>
    public static byte[] BuildWorkerSpinStub(ulong cfgAddr, ulong wakeCfgAddr, ulong backAddr, ulong dispatch) =>
        Fill(GeneratedStubs.WorkerSleep, (GeneratedStubs.WorkerSleep_Dispatch, dispatch), (GeneratedStubs.WorkerSleep_SpinCfg, cfgAddr), (GeneratedStubs.WorkerSleep_WakeCfg, wakeCfgAddr),
            (GeneratedStubs.WorkerSleep_Back, backAddr), (GeneratedStubs.WorkerSleep_Back2, backAddr));

    /// <summary>
    /// 4. Replaces "mov rdx,[rbx+88h]" at 0x021DAAA inside 0x021DA50 (gen: cbreuse.s). rbx = buffer, edi = bytes.
    /// Keeps the previous staging block when the allocator would hand out the same size class (small blocks) or the
    /// old block is large enough and at most twice the request (large blocks), skipping free + alloc and their lock.
    /// </summary>
    public static byte[] BuildCbReuseStub(ulong cfgAddr, ulong epilogAddr, ulong contAddr) =>
        Fill(GeneratedStubs.CbReuse, (GeneratedStubs.CbReuse_CbCfg, cfgAddr), (GeneratedStubs.CbReuse_CbCfg2, cfgAddr),
            (GeneratedStubs.CbReuse_Epilog, epilogAddr), (GeneratedStubs.CbReuse_Cont, contAddr));

    /// <summary>
    /// 4b. Replaces "mov rdx,[rbx+88h]" at 0x02320F0 in the batch commit 0x0232080 (gen: commit.s), right after the
    /// staging block was uploaded: parks it in the stash instead of freeing it; Map takes it back (see 4).
    /// </summary>
    public static byte[] BuildCbCommitStub(ulong cfgAddr, ulong freeAddr, ulong skipAddr, ulong backAddr) =>
        Fill(GeneratedStubs.CbCommit, (GeneratedStubs.CbCommit_CbCfg, cfgAddr), (GeneratedStubs.CbCommit_FreeAt, freeAddr),
            (GeneratedStubs.CbCommit_Skip, skipAddr), (GeneratedStubs.CbCommit_Back, backAddr));

    /// <summary>The stubs' stash slot for a buffer (must match commit.s / cbreuse.s).</summary>
    public static int StashSlot(ulong buffer) => (int)(unchecked((buffer >> 4) * 0x9E3779B97F4A7C15UL) >> 52);

    /// <summary>
    /// 1C. Replaces the CALL target of "call Sleep0" at 0x00617F8 inside the WaitAllWorkersIdle loop.
    /// Tells spinning workers to go to sleep right now (so the idle barrier is released in ~1us instead of up to 200us),
    /// then tail-jumps to the original Sleep(0) wrapper. The return address (0x00617FD) is untouched.
    /// </summary>
    public static byte[] BuildBarrierSleepStub(ulong spinCfgAddr, ulong sleepZeroFn, ulong waitConfig)
    {
        var a = new Asm64();
        a.MovImm64(0, spinCfgAddr);
        // The caller immediately rescans all workers. One bounded pause on the
        // first poll after a wake lets a spinning worker observe ForceExitSpin.
        // Further polls retain the original Sleep(0), even under contention.
        a.Emit(0x8B, 0x50, 0x30); // mov edx,[rax+30h] (previous flag)
        a.Emit(0xC7, 0x40, 0x30, 0x01, 0x00, 0x00, 0x00);
        a.Emit(0x85, 0xD2);
        a.JccRel32(0x85, "yield");
        a.MovImm64(1, waitConfig);
        a.Emit(0x83, 0x39, 0x01);
        a.JccRel32(0x85, "yield");
        a.Emit(0xFF, 0x41, 0x04); // diagnostic only, one main-thread writer
        for(int i=0; i<8; ++i) a.Emit(0xF3, 0x90);
        a.Emit(0x31, 0xC0, 0xC3); // return to original rescan
        a.Label("yield");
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
        // The complete Remove signature covers both paths to +0x62. After
        // unlinking, RCX is next and ZF is the result of testing that pointer.
        // Only the detached-node branch arrives with RCX == 0 and ZF == 0
        // (head != node). Read ZF first so a real tail removal stays dirty.
        a.JccRel32(0x84, "removed");
        a.Emit(0x48, 0x85, 0xC9);                           // test rcx,rcx
        a.JccRel32(0x84, "leave");                          // preserve any earlier invalidation
        a.Label("removed");
        a.MovImm64(0, cfgAddr);
        a.Emit(0xC7, 0x40, 0x04, 0x01, 0x00, 0x00, 0x00); // mov [rax+4],1 (Dirty) inside the lock
        a.Label("leave");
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
        a.Emit(0x49, 0xFF, 0x44, 0x24, 0x40); // inc qword ptr [r12 + 0x40] (RebuildCount, under the game lock)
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
