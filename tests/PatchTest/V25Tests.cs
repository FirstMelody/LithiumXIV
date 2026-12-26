using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using LithiumXIV;

// v2.5 additions: wake relay, TSC spin, staging-buffer reuse in 0x21DA50, stub unwind data.
internal static unsafe partial class Program
{
    [DllImport("ntdll.dll")] private static extern nint RtlLookupFunctionEntry(ulong pc, out ulong imageBase, nint history);
    [DllImport("ntdll.dll")] private static extern nint RtlVirtualUnwind(uint handlerType, ulong imageBase, ulong controlPc, nint functionEntry, byte* context, out nint handlerData, out ulong establisherFrame, nint contextPointers);
    [DllImport("kernel32.dll")] private static extern bool RtlAddFunctionTable(nint table, uint count, ulong baseAddress);
    [DllImport("kernel32.dll")] private static extern ushort RtlCaptureStackBackTrace(uint skip, uint count, nint* frames, nint hash);

    private const int R_RBX = 3, R_RBP = 5, R_RSI = 6, R_RDI = 7, R_R12 = 12, R_R13 = 13, R_R14 = 14, R_R15 = 15;

    private static int After(byte[] code, string hex, bool last = false)
    {
        var pat = Hex(hex);
        int found = -1;
        for (int i = 0; i + pat.Length <= code.Length; i++)
        {
            if (!code.AsSpan(i, pat.Length).SequenceEqual(pat)) continue;
            found = i + pat.Length;
            if (!last) break;
        }
        if (found < 0) throw new InvalidOperationException($"pattern {hex} not found");
        return found;
    }

    private static double tscPerUs;

    private static double CalibrateTsc()
    {
        nint fn = PlaceStub("rdtsc", Hex("0F 31 48 C1 E2 20 48 09 D0 C3"), false);
        var rdtsc = (delegate* unmanaged<ulong>)fn;
        long s0 = Stopwatch.GetTimestamp();
        ulong t0 = rdtsc();
        while (Stopwatch.GetTimestamp() - s0 < Stopwatch.Frequency / 50) { }
        ulong t1 = rdtsc();
        long s1 = Stopwatch.GetTimestamp();
        return (t1 - t0) / ((s1 - s0) * 1e6 / Stopwatch.Frequency);
    }

    // ------------------------------------------------------------------------------------------------------------
    // 1A+1B: only the first sleeper is signalled by the caller; the rest are relayed by woken workers
    // ------------------------------------------------------------------------------------------------------------
    private static void TestWakeChain(int direct = 1)
    {
        Console.WriteLine("\n== 1A/1B wake relay with real parked workers ==");
        var wake = (WakeWorkersConfig*)(page + 0x000);
        var spin = (WorkerSpinConfig*)(page + 0x040);
        nint region = G + 0x1010, target = G + 0x2000;
        byte[] origRegion = new byte[5], origFn = new byte[5];
        Marshal.Copy(region, origRegion, 0, 5);
        Marshal.Copy(target, origFn, 0, 5);

        *wake = default;
        wake->Enabled = 1; wake->MaxActiveWorkers = 6; wake->ChainEnabled = direct;
        wake->SetEventIatAddr = (ulong)(G + 0x108);
        wake->OrigTrampoline = (ulong)PlaceStub("WakeTrampoline2", NativeMem.BuildTrampolineBytes(target, origFn), false);
        *spin = default;
        spin->Enabled = 0; // park immediately
        spin->QueueHeadAddr = (ulong)(G + 0x120); spin->QueueTailAddr = (ulong)(G + 0x124);
        spin->WaitForSingleIat = (ulong)(G + 0x100);

        nint wakeStub = PlaceStub("WakeWorkers2", StubBuilders.BuildWakeWorkersStub((ulong)wake, (ulong)spin, (ulong)(page+0x1D0)), false);
        nint spinStub = PlaceStub("WorkerSpin2", StubBuilders.BuildWorkerSpinStub((ulong)spin, (ulong)wake, (ulong)(region + 30), (ulong)(page+0x1D0)), false);
        var jw = NativeMem.MakeJmpRel32(target, wakeStub, out _);
        var js = NativeMem.MakeJmpRel32(region, spinStub, out _);
        Check("patch WakeWorkers + WorkerSleep", NativeMem.TryAtomicPatch(target, jw, origFn, out _) && NativeMem.TryAtomicPatch(region, js, origRegion, out _));

        const int N = 8;
        nint tq = Alloc(0x40), arr = Alloc(N * 8), canary = Alloc(0x40);
        var evs = new nint[N]; var ws = new nint[N]; var threads = new Thread[N];
        for (int i = 0; i < N; i++)
        {
            evs[i] = CreateEventW(0, 0, 0, 0);
            ws[i] = Alloc(0x80);
            *(int*)(ws[i] + 0x38) = 1;
            *(nint*)(ws[i] + 0x40) = evs[i];
            ((nint*)arr)[i] = ws[i];
            nint w = ws[i];
            threads[i] = new Thread(() => ((delegate* unmanaged<nint, nint, nint>)(G + 0x1000))(w, canary)) { IsBackground = true };
            threads[i].Start();
        }
        *(nint*)(tq + 8) = arr; *(int*)(tq + 0x10) = N;
        Check("all 8 workers parked", SpinWait.SpinUntil(() => Volatile.Read(ref spin->KernelSleeps) == N, 3000));

        ((delegate* unmanaged<nint, void>)target)(tq);
        Check($"caller signalled exactly {direct} worker(s)", wake->SetEventCalls == direct, $"(SetEvent={wake->SetEventCalls})");
        Check("6 workers resumed via relay", SpinWait.SpinUntil(() => threads.Count(t => !t.IsAlive) == 6, 3000), $"(done={threads.Count(t => !t.IsAlive)})");
        Thread.Sleep(200);
        Check("the other 2 stay parked (cap = 6)", threads.Count(t => t.IsAlive) == 2);
        Check($"{6-direct} relay wakes, no token left", wake->ChainWakes == 6-direct && wake->ChainPending == 0, $"(chain={wake->ChainWakes}, pending={wake->ChainPending})");
        Check("relay recorded the queue", wake->QueuePtr == (ulong)tq);
        int awake = 0;
        for (int i = 0; i < N; i++) if (*(int*)(ws[i] + 0x38) == 1) awake++;
        Check("every resumed worker's state is 1 (signalled once)", awake == 6, $"({awake})");

        // A second round with the chain off behaves like v2.4: the caller signals every sleeper itself.
        wake->ChainEnabled = 0;
        wake->MaxActiveWorkers = 8;
        wake->SetEventCalls = 0;
        ((delegate* unmanaged<nint, void>)target)(tq);
        Check("chain off: remaining 2 woken directly", SpinWait.SpinUntil(() => threads.All(t => !t.IsAlive), 3000) && wake->SetEventCalls == 2, $"(SetEvent={wake->SetEventCalls})");
        Check("canary untouched", *(long*)canary == 0);

        TestOverlappingBatches(direct, target, tq, ws, evs);
        Check("restore", NativeMem.TryAtomicPatch(target, origFn, jw, out _) && NativeMem.TryAtomicPatch(region, origRegion, js, out _));
    }

    // ------------------------------------------------------------------------------------------------------------
    // 1B: wall-clock spin
    // ------------------------------------------------------------------------------------------------------------
    private static void TestTscSpin()
    {
        Console.WriteLine("\n== 1B TSC spin ==");
        tscPerUs = CalibrateTsc();
        Check("TSC calibrated", tscPerUs > 100 && tscPerUs < 10000, $"({tscPerUs:F1} ticks/us)");
        var wake = (WakeWorkersConfig*)(page + 0x000);
        var spin = (WorkerSpinConfig*)(page + 0x040);
        nint region = G + 0x1010;
        byte[] origRegion = new byte[5];
        Marshal.Copy(region, origRegion, 0, 5);
        wake->ChainEnabled = 0;
        *spin = default;
        spin->Enabled = 1; spin->SpinIterations = 1;
        spin->SpinTicks = (ulong)(50_000 * tscPerUs); // 50 ms
        spin->QueueHeadAddr = (ulong)(G + 0x120); spin->QueueTailAddr = (ulong)(G + 0x124);
        spin->WaitForSingleIat = (ulong)(G + 0x100);
        nint stub = PlaceStub("WorkerSpin3", StubBuilders.BuildWorkerSpinStub((ulong)spin, (ulong)wake, (ulong)(region + 30), (ulong)(page+0x1D0)), false);
        var js = NativeMem.MakeJmpRel32(region, stub, out _);
        Check("patch", NativeMem.TryAtomicPatch(region, js, origRegion, out _));

        nint w = Alloc(0x80), canary = Alloc(0x40), ev = CreateEventW(0, 0, 0, 0);
        *(nint*)(w + 0x40) = ev;
        Thread Start()
        {
            *(int*)(w + 0x38) = 1;
            var t = new Thread(() => ((delegate* unmanaged<nint, nint, nint>)(G + 0x1000))(w, canary)) { IsBackground = true };
            t.Start();
            return t;
        }

        var mode = (int*)(page+0x1D0);
        mode[1] = 1;
        *(int*)(w+0x38)=2;
        *(int*)(G+0x120) += 1;
        ((delegate* unmanaged<nint,nint,nint>)(G+0x1000))(w,canary);
        Check("drain consumes just one pending ticket", *(int*)(w+0x38)==1 && spin->SpinSaves==0 && spin->KernelSleeps==0);
        *(int*)(G+0x124)=*(int*)(G+0x120);
        var sw = Stopwatch.StartNew();
        var t1 = Start();
        bool slept = SpinWait.SpinUntil(() => Volatile.Read(ref spin->KernelSleeps) == 1, 3000);
        double ms = sw.Elapsed.TotalMilliseconds;
        Check("spins ~50 ms of TSC time before sleeping (iteration count ignored)", slept && ms >= 45 && ms < 1000, $"({ms:F1} ms)");
        SetEvent(ev);
        Check("worker resumes", t1.Join(3000));

        var t2 = Start();
        Thread.Sleep(10);
        *(int*)(G + 0x120) += 1; // work arrives
        sw.Restart();
        Check("new work ends the spin without sleeping", t2.Join(1000) && spin->SpinSaves == 1 && spin->KernelSleeps == 1, $"({sw.Elapsed.TotalMilliseconds:F1} ms)");
        *(int*)(G + 0x124) = *(int*)(G + 0x120);

        spin->ForceExitSpin = 1;
        sw.Restart();
        var t3 = Start();
        bool fast = SpinWait.SpinUntil(() => Volatile.Read(ref spin->KernelSleeps) == 2, 3000);
        Check("ForceExitSpin sleeps at once", fast && sw.Elapsed.TotalMilliseconds < 30, $"({sw.Elapsed.TotalMilliseconds:F1} ms)");
        SetEvent(ev);
        Check("worker resumes", t3.Join(3000));
        mode[1]=0;
        Check("restore", NativeMem.TryAtomicPatch(region, origRegion, js, out _));
    }

    // ------------------------------------------------------------------------------------------------------------
    // Unwind data (synthetic parent frames) + 4: staging-buffer reuse, run against the real 0x21DA50 bytes
    // ------------------------------------------------------------------------------------------------------------
    private static readonly byte[] CbFn = Hex(
        "48 89 5C 24 08 57 48 83 EC 20 48 8B D9 8B 49 38 41 8B F8 45 85 C0 75 04 8B F9 2B FA 8D 04 3A 3B C8 0F 82 86 00 00 00 " +
        "8B 4B 3C F6 C1 03 74 06 41 F6 C1 01 75 78 8B 05 29 2F 6E 02 48 83 7C C3 40 00 74 6A F6 C1 11 74 12 48 8B 83 90 00 00 00 " +
        "48 8B 5C 24 30 48 83 C4 20 5F C3 48 8B 93 88 00 00 00 48 85 D2 74 1C 48 8B 05 9B 0E 6E 02 48 8B 48 10 48 8B 01 FF 50 20 " +
        "48 C7 83 88 00 00 00 00 00 00 00 48 8B 05 7F 0E 6E 02 41 B8 10 00 00 00 8B D7 48 8B 48 10 48 8B 01 FF 50 10 48 89 83 88 " +
        "00 00 00 48 8B 5C 24 30 48 83 C4 20 5F C3 48 8B 5C 24 30 33 C0 48 83 C4 20 5F C3");
    private const int CbFnOff = 0x6000, CbThunkOff = 0x6800, CbCaptureOff = 0x6900, CbSite = 0x5A, CbEpilog = 0xA2, CbCont = 0x61;
    private const int CmFnOff = 0x6A00, CmRetOff = 0x6F00, CmSite = 0x70, CmBack = 0x77, CmFree = 0x7C, CmSkip = 0xB0;
    private static readonly byte[] CmFn = Hex(
        "45 85 C0 0F 84 CF 00 00 00 48 89 7C 24 20 41 56 48 83 EC 40 4C 8B B1 B8 17 00 00 48 8B FA 48 89 " +
        "5C 24 50 48 89 6C 24 58 33 ED 48 89 74 24 60 41 8B F0 48 8B 1F 48 85 DB 74 5C 48 8B 8B 88 00 00 " +
        "00 48 85 C9 74 6A 8B 15 E4 E8 6C 02 45 33 C9 49 8B 06 45 33 C0 89 6C 24 30 89 6C 24 28 48 8B 54 " +
        "D3 40 48 89 4C 24 20 49 8B CE FF 90 80 01 00 00 48 8B 93 88 00 00 00 48 85 D2 74 34 48 8B 05 55 " +
        "C8 6C 02 48 8B 48 10 48 8B 01 FF 50 20 48 89 AB 88 00 00 00 EB 1A 48 8B 4F 08 48 85 C9 74 11 48 " +
        "39 A9 A0 00 00 00 74 08 49 8B D6 E8 90 5E FE FF 48 83 C7 18 48 83 EE 01 0F 85 74 FF FF FF 48 8B " +
        "74 24 60 48 8B 6C 24 58 48 8B 5C 24 50 48 8B 7C 24 68 48 83 C4 40 41 5E C3");
    private static int updateCalls;
    private static nint lastUploadSrc, lastFreed;
    private static nint commitStub;
    private static nint P0;

    [UnmanagedCallersOnly]
    private static void FakeUpdateSubresource(nint ctx, nint dst, uint sub, nint box, nint src, uint rowPitch, uint depthPitch)
    {
        updateCalls++;
        lastUploadSrc = src;
    }

    private static int allocCalls, freeCalls, sizeCalls;
    private static nint nextAlloc;
    private static ulong largeSize;
    private static nint[] captured = Array.Empty<nint>();

    private static nint walkCtx;

    [UnmanagedCallersOnly]
    private static void WalkFromContext()
    {
        byte* ctx = (byte*)walkCtx;
        var rips = new List<nint>();
        for (int i = 0; i < 6; i++)
        {
            ulong ip = *(ulong*)(ctx + 0xF8);
            rips.Add((nint)ip);
            nint fn = RtlLookupFunctionEntry(ip, out ulong ib, 0);
            if (fn == 0) break; // no leaf frames expected here
            RtlVirtualUnwind(0, ib, ip, fn, ctx, out _, out _, 0);
        }
        captured = rips.ToArray();
    }

    [UnmanagedCallersOnly] private static nint FakeAlloc(nint self, uint size, uint align) { allocCalls++; return nextAlloc; }
    [UnmanagedCallersOnly] private static void FakeFree(nint self, nint p) { freeCalls++; lastFreed = p; }

    [UnmanagedCallersOnly]
    private static ulong FakeGetSize(nint self, nint p)
    {
        sizeCalls++;
        return largeSize;
    }

    private static void WriteUnwind(ref int at, (byte Off, byte Code, byte Info)[] codes, ushort[] extra, byte prolog, out uint rva)
    {
        // codes: (offset, op, info) already in descending order; extra: optional data slot after a code (index-aligned, 0xFFFF = none)
        var slots = new List<ushort>();
        for (int i = 0; i < codes.Length; i++)
        {
            slots.Add((ushort)(codes[i].Off | ((codes[i].Code | (codes[i].Info << 4)) << 8)));
            if (extra[i] != 0xFFFF) slots.Add(extra[i]);
        }
        at = (at + 3) & ~3;
        rva = (uint)at;
        byte* p = (byte*)(G + at);
        p[0] = 1; p[1] = prolog; p[2] = (byte)slots.Count; p[3] = 0;
        for (int i = 0; i < slots.Count; i++) ((ushort*)(p + 4))[i] = slots[i];
        at += 4 + ((slots.Count + 1) & ~1) * 2;
    }

    private static (ulong[] Regs, ulong Rip, ulong Rsp) Unwind(nint ip, int stackQwords, out nint stackBase)
    {
        nint mem = Alloc(0x2000);
        stackBase = mem + 0x800;
        for (int i = 0; i < stackQwords; i++) ((ulong*)stackBase)[i] = 0x5100 + (ulong)i;
        byte* ctx = (byte*)Alloc(0x1000);
        for (int r = 0; r < 16; r++) *(ulong*)(ctx + 0x78 + r * 8) = 0xEE00 + (ulong)r;
        *(ulong*)(ctx + 0x98) = (ulong)stackBase;
        *(ulong*)(ctx + 0xF8) = (ulong)ip;
        nint fn = RtlLookupFunctionEntry((ulong)ip, out ulong ib, 0);
        if (fn == 0) return (Array.Empty<ulong>(), 0, 0);
        RtlVirtualUnwind(0, ib, (ulong)ip, fn, ctx, out _, out _, 0);
        var regs = new ulong[16];
        for (int r = 0; r < 16; r++) regs[r] = *(ulong*)(ctx + 0x78 + r * 8);
        return (regs, *(ulong*)(ctx + 0xF8), *(ulong*)(ctx + 0x98));
    }

    private static void ExpectFrame(string name, nint ip, int qwords, (int Reg, int Slot)[] saved, int retSlot)
    {
        var (regs, rip, rsp) = Unwind(ip, qwords, out nint sb);
        if (regs.Length == 0) { Check($"unwind {name}", false, "(no function entry)"); return; }
        bool ok = rip == 0x5100 + (ulong)retSlot && rsp == (ulong)(sb + (retSlot + 1) * 8);
        string bad = "";
        foreach (var (reg, slot) in saved)
            if (regs[reg] != 0x5100 + (ulong)slot) { ok = false; bad += $" r{reg}=0x{regs[reg]:X}(want slot {slot})"; }
        Check($"unwind {name}", ok, ok ? "" : $"(rip=0x{rip:X} rsp=+0x{(long)rsp - (long)sb:X}{bad})");
    }

    private static void TestUnwindAndCbReuse()
    {
        Console.WriteLine("\n== unwind data for stubs (synthetic parent frames) ==");
        // Parent .pdata for the fake image. F1 and the notifier region get synthetic prologs with stack-relative saves.
        int at = 0x7100;
        WriteUnwind(ref at, new[] { ((byte)11, (byte)4, (byte)R_R15), ((byte)6, (byte)2, (byte)4), ((byte)2, (byte)0, (byte)R_RBP), ((byte)1, (byte)0, (byte)R_RSI) },
            new ushort[] { 4, 0xFFFF, 0xFFFF, 0xFFFF }, 11, out uint uF1);                       // push rsi; push rbp; sub rsp,28h; mov [rsp+20h],r15
        WriteUnwind(ref at, new[] { ((byte)10, (byte)4, (byte)R_RBP), ((byte)5, (byte)2, (byte)5), ((byte)1, (byte)0, (byte)R_RBX) },
            new ushort[] { 5, 0xFFFF, 0xFFFF }, 10, out uint uNt);                                // push rbx; sub rsp,30h; mov [rsp+28h],rbp
        WriteUnwind(ref at, new[] { ((byte)10, (byte)2, (byte)3), ((byte)6, (byte)0, (byte)R_RDI), ((byte)5, (byte)4, (byte)R_RBX) },
            new ushort[] { 0xFFFF, 0xFFFF, 6 }, 10, out uint uCb);                                // the real 0x21DA50 prolog
        WriteUnwind(ref at, new[] { ((byte)4, (byte)2, (byte)4) }, new ushort[] { 0xFFFF }, 4, out uint uTh); // sub rsp,28h (thunk and capture fn)
        WriteUnwind(ref at, new[] { ((byte)0x14, (byte)4, (byte)R_RSI), ((byte)0x14, (byte)4, (byte)R_RBP), ((byte)0x14, (byte)4, (byte)R_RBX),
                ((byte)0x14, (byte)2, (byte)7), ((byte)0x10, (byte)0, (byte)R_R14), ((byte)0x0E, (byte)4, (byte)R_RDI) },
            new ushort[] { 0xC, 0xB, 0xA, 0xFFFF, 0xFFFF, 0xD }, 0x14, out uint uCm);
        uint* pd = (uint*)(G + 0x7000);
        uint[] table =
        {
            0x1000, 0x1040, uF1, 0x3000, 0x3200, uNt, (uint)CbFnOff, (uint)(CbFnOff + CbFn.Length), uCb,
            (uint)CbThunkOff, (uint)CbThunkOff + 0x10, uTh, (uint)CbCaptureOff, (uint)CbCaptureOff + 0x60, uTh,
            (uint)CmFnOff, (uint)(CmFnOff + CmFn.Length), uCm,
        };
        for (int i = 0; i < table.Length; i++) pd[i] = table[i];
        Check("RtlAddFunctionTable for the fake image", RtlAddFunctionTable(G + 0x7000, (uint)table.Length / 3, (ulong)G));

        // Same placement and registration as the plugin.
        var ur = new UnwindRegistrar(page, 0x4000, 0x3000);
        var wake = (WakeWorkersConfig*)(page + 0x000);
        var spin = (WorkerSpinConfig*)(page + 0x040);
        var cb = (CbReuseConfig*)(page + 0x120);

        byte[] wakeCode = StubBuilders.BuildWakeWorkersStub((ulong)wake, (ulong)spin, (ulong)(page+0x1D0));
        nint wakeStub = PlaceStub("WakeU", wakeCode, false);
        Check("register wake", ur.Add(wakeStub, wakeCode.Length, GeneratedStubs.Wake_Unwind, 0) == null);

        byte[] spinCode = StubBuilders.BuildWorkerSpinStub((ulong)spin, (ulong)wake, (ulong)(G + 0x1010 + 30), (ulong)(page+0x1D0));
        nint spinStub = PlaceStub("SpinU", spinCode, false);
        const int split = GeneratedStubs.WorkerSleep_Split;
        string? e1 = ur.Add(spinStub, split, Array.Empty<(byte, byte, byte)>(), G + 0x1010);
        string? e2 = ur.Add(spinStub + split, spinCode.Length - split, StubBuilders.ShiftUnwind(GeneratedStubs.WorkerSleep_Unwind, split), G + 0x1010);
        Check("register spin (two entries)", e1 == null && e2 == null, $"{e1} {e2}");

        byte[] ntCode = StubBuilders.BuildNotifierCompactStub(0x1000, true, (ulong)(G + 0x302E));
        nint ntStub = PlaceStub("NotifierU", ntCode, false);
        string? e3 = ur.Add(ntStub, ntCode.Length, new (byte, byte, byte)[] { (1, 0, 6), (2, 0, 7), (4, 0, 12), (6, 0, 13), (10, 2, 3) }, G + 0x3010);
        Check("register notifier", e3 == null, e3 ?? "");

        nint site = G + CbFnOff + CbSite;
        byte[] cbCode = StubBuilders.BuildCbReuseStub((ulong)cb, (ulong)(G + CbFnOff + CbEpilog), (ulong)(G + CbFnOff + CbCont));
        nint cbStub = PlaceStub("CbReuse", cbCode);
        string? e4 = ur.Add(cbStub, cbCode.Length, GeneratedStubs.CbReuse_Unwind, site);
        Check("register cbreuse", e4 == null, e4 ?? "");
        byte[] cmCode = StubBuilders.BuildCbCommitStub((ulong)cb, (ulong)(G + CmFnOff + CmFree), (ulong)(G + CmFnOff + CmSkip), (ulong)(G + CmFnOff + CmBack));
        commitStub = PlaceStub("CbCommit", cmCode);
        string? e5 = ur.Add(commitStub, cmCode.Length, GeneratedStubs.CbCommit_Unwind, G + CmFnOff + CmSite);
        Check("register cbcommit (parent found through the fake .pdata)", e5 == null, e5 ?? "");
        Check("rejects a site inside the parent prolog", ur.Add(cbStub, 1, GeneratedStubs.CbReuse_Unwind, G + CbFnOff + 3) != null);
        Check("code stays below the unwind area", cursor < 0x3000, $"(cursor=0x{cursor:X})");
        string? reg = ur.Register();
        Check("RtlAddGrowableFunctionTable", reg == null, reg ?? "");

        // wake: both the direct loop and the deferred second event use 30h + 7 pushes.
        foreach (bool last in new[]{false,true})
            ExpectFrame($"wake @SetEvent last={last}", wakeStub + After(wakeCode, "49 8B 44 24 08 FF 10", last), 18,
                new[] { (R_R14, 6), (R_R13, 7), (R_R12, 8), (R_RDI, 9), (R_RSI, 10), (R_RBP, 11), (R_RBX, 12) }, 13);
        // spin: parked in WaitForSingleObject, running in F1's frame (rsp -> 28h alloc with r15 at +20h, rbp, rsi, ret)
        ExpectFrame("spin @Wait", spinStub + After(spinCode, "49 8B 40 18 FF 10"), 12,
            new[] { (R_R15, 4), (R_RBP, 5), (R_RSI, 6) }, 7);
        // spin relay: own 28h + r12, rdi, rbx, then F1's frame; F1's stack-relative r15 save must move by 40h
        ExpectFrame("spin relay @SetEvent", spinStub + After(spinCode, "49 8B 44 24 08 FF 10", last: true), 20,
            new[] { (R_R12, 5), (R_RDI, 6), (R_RBX, 7), (R_R15, 12), (R_RBP, 13), (R_RSI, 14) }, 15);
        // notifier: own 20h + r13, r12, rdi, rsi, then synthetic parent 30h (rbp at +28h), rbx, ret
        ExpectFrame("notifier @vfunc", ntStub + After(ntCode, "FF 50 10"), 20,
            new[] { (R_R13, 4), (R_R12, 5), (R_RDI, 6), (R_RSI, 7), (R_RBP, 13), (R_RBX, 14) }, 15);
        // cbreuse: no frame of its own; 0x21DA50's frame (20h, rdi, ret, rbx home)
        ExpectFrame("cbreuse @GetSize", cbStub + After(cbCode, "FF 50 48"), 8,
            new[] { (R_RDI, 4), (R_RBX, 6) }, 5);

        TestCbReuse(cb, cbStub, cbCode);
    }

    // 4b: the batch commit parks the uploaded block; Map takes it back. Runs the real 0x232080 bytes.
    private static void TestCbCommit(CbReuseConfig* cfg, nint buf, nint small)
    {
        Console.WriteLine("\n== 4b staging stash between commit (0x232080) and Map ==");
        var fn = (byte[])CmFn.Clone();
        Check("commit copy matches the plugin's patch layout",
            fn.Length == 0xD9 && fn[CmSite] == 0x48 && fn[CmSite + 2] == 0x93 && fn[CmFree] == 0x48 && fn[CmSkip] == 0x48 && fn[CmBack] == 0x48);
        void Rip(int insn, int dispAt, int len, int targetOff) => BitConverter.GetBytes((int)((G + targetOff) - (G + CmFnOff + insn + len))).CopyTo(fn, dispAt);
        Rip(0x46, 0x48, 6, 0x210);  // mov edx,[frame index]
        Rip(0x7C, 0x7F, 7, 0x208);  // mov rax,[holder]
        Rip(0xAB, 0xAC, 5, CmRetOff);
        PutG(CmRetOff, new byte[] { 0xC3 });
        PutG(CmFnOff, fn);
        *(int*)(G + 0x210) = 0;

        nint owner = Alloc(0x2000), ctx = Alloc(0x40), ctxVt = Alloc(0x200), list = Alloc(0x40);
        delegate* unmanaged<nint, nint, uint, nint, nint, uint, uint, void> pUpd = &FakeUpdateSubresource;
        *(nint*)(ctxVt + 0x180) = (nint)pUpd;
        *(nint*)ctx = ctxVt;
        *(nint*)(owner + 0x17B8) = ctx;
        *(nint*)list = buf;
        *(long*)(buf + 0x40) = 0x4040; // the D3D buffer for frame 0

        nint table = NativeMem.VirtualAlloc(0, (nuint)(CbReuseConfig.StashSlots * 16), NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        cfg->StashTable = (ulong)table;
        cfg->StashEnabled = 1;
        cfg->Stats = 1;
        nint slot = table + StubBuilders.StashSlot((ulong)buf) * 16;

        nint site = G + CmFnOff + CmSite;
        byte[] orig = new byte[5]; Marshal.Copy(site, orig, 0, 5);
        var jmp = NativeMem.MakeJmpRel32(site, commitStub, out _);
        Check("patch commit at +70 (same qword offset as the game)", ((long)site & 7) == 0 && NativeMem.TryAtomicPatch(site, jmp, orig, out _));

        (int U, int F, nint Src) Commit(nint block)
        {
            *(nint*)(buf + 0x88) = block;
            updateCalls = freeCalls = 0; lastUploadSrc = lastFreed = 0;
            ((delegate* unmanaged<nint, nint, int, void>)(G + CmFnOff))(owner, list, 1);
            return (updateCalls, freeCalls, lastUploadSrc);
        }
        (nint Ret, int A, int F) Map(int count)
        {
            *(int*)(P0 + 0x10) = 40;
            *(int*)(buf + 0x3C) = 0;
            allocCalls = freeCalls = 0;
            nint ret = ((delegate* unmanaged<nint, int, int, int, nint>)(G + CbThunkOff))(buf, 0, count, 0);
            return (ret, allocCalls, freeCalls);
        }

        long puts0 = cfg->StashPuts, takes0 = cfg->StashTakes, ev0 = cfg->StashEvicts;
        var c = Commit(small);
        Check("commit uploads, parks the block, does not free",
            c == (1, 0, small) && *(nint*)(buf + 0x88) == 0 && *(nint*)slot == buf && *(nint*)(slot + 8) == small && cfg->StashPuts == puts0 + 1, $"{c}");
        var m = Map(40);
        Check("Map takes the parked block back and reuses it",
            m == (small, 0, 0) && *(nint*)(buf + 0x88) == small && *(nint*)slot == 0 && *(nint*)(slot + 8) == 0 && cfg->StashTakes == takes0 + 1, $"{m}");
        Commit(small);
        m = Map(64);
        Check("parked block of another size class: freed + fresh alloc", m == (nextAlloc, 1, 1) && *(nint*)slot == 0, $"{m}");

        *(nint*)slot = 0x123450; *(nint*)(slot + 8) = small + 0x100;  // another buffer hashed here
        c = Commit(small);
        Check("displaced block is freed by the original code",
            c == (1, 1, small) && lastFreed == small + 0x100 && *(nint*)slot == buf && *(nint*)(slot + 8) == small && *(nint*)(buf + 0x88) == 0 && cfg->StashEvicts == ev0 + 1,
            $"{c} freed=0x{lastFreed:X}");
        *(nint*)(slot + 8) = 0; *(nint*)slot = 0;

        *(nint*)slot = 0x123450; *(nint*)(slot + 8) = small + 0x100;
        long noOld0 = cfg->NoOld;
        m = Map(40);
        Check("Map leaves another buffer's parked block alone", m == (nextAlloc, 1, 0) && *(nint*)(slot + 8) == small + 0x100 && cfg->NoOld == noOld0 + 1, $"{m}");
        *(nint*)(slot + 8) = 0; *(nint*)slot = 0;

        c = Commit(0);
        Check("nothing staged: no upload, nothing parked", c == (0, 0, 0) && *(nint*)slot == 0);

        cfg->StashEnabled = 0;
        c = Commit(small);
        Check("stash off: original upload + free", c == (1, 1, small) && lastFreed == small && *(nint*)(buf + 0x88) == 0 && *(nint*)slot == 0);
        *(nint*)slot = buf; *(nint*)(slot + 8) = small;
        long noOld = cfg->NoOld;
        m = Map(40);
        Check("stash off: Map ignores parked blocks", m == (nextAlloc, 1, 0) && cfg->NoOld == noOld + 1 && *(nint*)(slot + 8) == small);
        *(nint*)slot = 0; *(nint*)(slot + 8) = 0;
        cfg->StashEnabled = 1;
        cfg->Enabled = 0;
        c = Commit(small);
        Check("module off: original upload + free", c == (1, 1, small) && *(nint*)slot == 0);
        cfg->Enabled = 1;

        // Exercise all four positions at both ends of the actual 4096-slot table.
        // Select synthetic buffer addresses by hash, never touch live game memory.
        nint originalBuffer = buf;
        var arena = Alloc(0x200000);
        var buckets = new Dictionary<int, List<nint>>();
        for(int off=0; off<0x1fff00; off+=16)
        {
            var b=arena+off;
            int k=StubBuilders.StashSlot((ulong)b);
            if(k>=4 && k<4092) continue;
            if(!buckets.TryGetValue(k,out var keys)) buckets[k]=keys=new List<nint>();
            if(keys.Count==0 || b-keys[^1]>=0x100) keys.Add(b);
        }
        void SelectBuffer(nint b)
        {
            buf=b; *(nint*)list=b;
            *(int*)(b+0x38)=0x10000; *(int*)(b+0x3c)=0;
            *(long*)(b+0x40)=0x4040; *(nint*)(b+0x88)=0;
        }
        static bool Empty(nint table) => new ReadOnlySpan<byte>((void*)table,65536).IndexOfAnyExcept((byte)0)<0;
        Check("257 test table initially empty",Empty(table));
        foreach(int k in new[]{0,1,2,3,4092,4093,4094,4095})
        {
            var keys=buckets[k];
            cfg->SearchPeers=1; cfg->FourWay=1;
            cfg->Stats=k%2;
            bool uploaded=true;
            for(int i=0;i<4;i++)
            {
                SelectBuffer(keys[i]);
                nint block=small+i*64;
                uploaded &= Commit(block)==(1,0,block) && *(nint*)(buf+0x88)==0;
            }
            Check($"257 slot {k} stores four colliding keys without freeing",uploaded);
            SelectBuffer(keys[4]);
            Check($"257 slot {k} fifth key frees only primary", Commit(small+256)==(1,1,small+256) && lastFreed==small);
            Check($"257 slot {k} primary take",Map(40)==(small+256,0,0));
            SelectBuffer(keys[1]);
            Check($"257 slot {k} replaces matching peer despite empty primary",Commit(small+320)==(1,1,small+320) && lastFreed==small+64);
            cfg->FourWay=0;
            Check($"257 slot {k} takes peer after disable",Map(40)==(small+320,0,0));
            SelectBuffer(keys[3]);
            Check($"257 slot {k} other size frees only its own block",Map(64)==(nextAlloc,1,1) && lastFreed==small+192);
            SelectBuffer(keys[2]);
            Check($"257 slot {k} exact remaining identity",Map(40)==(small+128,0,0) && Empty(table));
            SelectBuffer(keys[0]);Commit(small);
            SelectBuffer(keys[1]);
            Check($"257 slot {k} direct placement restored",Commit(small+64)==(1,1,small+64) && lastFreed==small && Map(40)==(small+64,0,0) && Empty(table));
        }
        SelectBuffer(originalBuffer);
        cfg->Stats=1;
        cfg->FourWay=0;

        Check("restore commit", NativeMem.TryAtomicPatch(site, orig, jmp, out _));
        c = Commit(small);
        Check("restored commit frees", c == (1, 1, small));
    }

    private static void TestCbReuse(CbReuseConfig* cfg, nint stub, byte[] stubCode)
    {
        Console.WriteLine("\n== 4 staging-buffer reuse (0x21DA50) ==");
        var fn = (byte[])CbFn.Clone();
        Check("function copy matches the plugin's patch layout", fn.Length == 0xBA && fn[CbSite] == 0x48 && fn[CbSite + 2] == 0x93 && fn[CbEpilog] == 0x48 && fn[CbCont] == 0x48);
        void Rip(int insn, int dispAt, int len, int targetOff) => BitConverter.GetBytes((int)((G + targetOff) - (G + CbFnOff + insn + len))).CopyTo(fn, dispAt);
        Rip(0x35, 0x37, 6, 0x200);  // mov eax,[index]
        Rip(0x66, 0x69, 7, 0x208);  // mov rax,[holder]
        Rip(0x82, 0x85, 7, 0x208);
        PutG(CbFnOff, fn);
        // thunk: sub rsp,28h; call fn; add rsp,28h; ret
        var thunk = new List<byte> { 0x48, 0x83, 0xEC, 0x28, 0xE8 };
        thunk.AddRange(BitConverter.GetBytes((int)((G + CbFnOff) - (G + CbThunkOff + 9))));
        thunk.AddRange(new byte[] { 0x48, 0x83, 0xC4, 0x28, 0xC3 });
        PutG(CbThunkOff, thunk.ToArray());
        var call = (delegate* unmanaged<nint, int, int, int, nint>)(G + CbThunkOff);

        // Fake allocator: A (vtable alloc/free), backing B (GetSize), pool table T, small pool P, large region L.
        nint vtA = Alloc(0x100), vtA2 = Alloc(0x100), vtB = Alloc(0x100);
        nint Wr = Alloc(0x1100), A = Wr + 0x90, vtW = Alloc(0x100), B = Alloc(0x100), T = Alloc(0x100), H = Alloc(0x100), P = Alloc(0x10000), L = Alloc(0x10000), buf = Alloc(0x100);
        P0 = P;
        delegate* unmanaged<nint, uint, uint, nint> pAlloc = &FakeAlloc;
        delegate* unmanaged<nint, nint, void> pFree = &FakeFree;
        delegate* unmanaged<nint, nint, ulong> pSize = &FakeGetSize;
        foreach (nint vt in new[] { vtA, vtA2, vtW }) { *(nint*)(vt + 0x10) = (nint)pAlloc; *(nint*)(vt + 0x20) = (nint)pFree; }
        *(nint*)(vtB + 0x48) = (nint)pSize;
        *(nint*)A = vtA; *(nint*)(A + 0x108) = B; *(nint*)(A + 0x110) = T; *(int*)(A + 0x130) = 1;
        *(nint*)B = vtB;
        *(nint*)(T + 0x10) = P;
        *(int*)(P + 0x1C) = 0; *(int*)(P + 0x4000 + 0x1C) = 0;
        *(int*)(L + 0x1C) = 7;
        *(nint*)(H + 0x10) = A;
        *(int*)(G + 0x200) = 0; *(nint*)(G + 0x208) = H;
        *(int*)(buf + 0x38) = 0x10000; *(int*)(buf + 0x3C) = 0; *(long*)(buf + 0x40) = 1; *(long*)(buf + 0x90) = 0x777;
        nextAlloc = P + 0x2000;

        *cfg = default;
        cfg->Enabled = 1; cfg->Stats = 1;
        cfg->AllocHolderAddr = (ulong)(G + 0x208);
        cfg->ExpectedVtable = (ulong)vtA;

        nint site = G + CbFnOff + CbSite;
        byte[] origSite = new byte[5]; Marshal.Copy(site, origSite, 0, 5);
        var jmp = NativeMem.MakeJmpRel32(site, stub, out _);
        Check("patch at +5A (same qword offset as the game)", ((long)site & 7) == 2 && NativeMem.TryAtomicPatch(site, jmp, origSite, out _));

        (nint Ret, int A, int F, int S) Run(nint old, int count, int blockSize = 40, ulong large = 0, int flags = 0)
        {
            *(int*)(P + 0x10) = blockSize; *(int*)(P + 0x4000 + 0x10) = blockSize;
            *(nint*)(buf + 0x88) = old;
            *(int*)(buf + 0x3C) = flags;
            largeSize = large;
            allocCalls = freeCalls = sizeCalls = 0;
            nint r = call(buf, 0, count, 0);
            return (r, allocCalls, freeCalls, sizeCalls);
        }

        nint small = P + 0x40, far = P + 0x4040, big = L + 0x40;
        var r = Run(small, 40);
        Check("small, same class: reused without free/alloc", r == (small, 0, 0, 0) && *(nint*)(buf + 0x88) == small && cfg->SmallHits == 1, $"{r}");
        r = Run(small, 33);
        Check("small, 33 rounds to the same 40-byte class", r == (small, 0, 0, 0));
        r = Run(small, 41);
        Check("small, class changes: original free + alloc", r == (nextAlloc, 1, 1, 0) && *(nint*)(buf + 0x88) == nextAlloc && cfg->Misses == 1, $"{r}");
        r = Run(small, 1, blockSize: 16);
        Check("small, 1 byte uses the 16-byte minimum class", r == (small, 0, 0, 0));
        r = Run(small, 200);
        Check("small old block, large request: original path", r == (nextAlloc, 1, 1, 0));
        r = Run(0, 40);
        Check("no old block: alloc only", r == (nextAlloc, 1, 0, 0) && cfg->NoOld == 1, $"{r}");
        r = Run(big, 300, large: 400);
        Check("large, 300 in a 400-byte block: reused", r == (big, 0, 0, 1) && cfg->LargeHits == 1, $"{r}");
        r = Run(big, 300, large: 700);
        Check("large, block > 2x request: original path", r == (nextAlloc, 1, 1, 1));
        r = Run(big, 300, large: 299);
        Check("large, block too small: original path", r == (nextAlloc, 1, 1, 1));
        r = Run(big, 100, large: 400);
        Check("large old block, small request: original path, no GetSize", r == (nextAlloc, 1, 1, 0));
        r = Run(far, 300, large: 300);
        Check("pool index valid but beyond the pool's 16 KiB: treated as large", r == (far, 0, 0, 1));
        r = Run(small, 40, flags: 0x10);
        Check("flag 0x11 path returns [buf+90h] untouched", r == (0x777, 0, 0, 0));

        // Live walk from a native GetSize the stub calls: RtlCaptureContext there, then a callback unwinds frame by
        // frame (RtlLookupFunctionEntry + RtlVirtualUnwind, like debuggers) while the frames are still live.
        // sub rsp,28h; RtlCaptureContext(ctx); call Walk; mov rax,[size]; add rsp,28h; ret
        nint sizeCell = Alloc(0x10);
        *(ulong*)sizeCell = 400;
        walkCtx = Alloc(0x1000);
        delegate* unmanaged<void> pWalk = &WalkFromContext;
        var cap = new List<byte> { 0x48, 0x83, 0xEC, 0x28, 0x48, 0xB9 };
        cap.AddRange(BitConverter.GetBytes((long)walkCtx));
        cap.Add(0x48); cap.Add(0xB8);
        cap.AddRange(BitConverter.GetBytes((long)GetProcAddress(GetModuleHandleW("ntdll.dll"), "RtlCaptureContext")));
        cap.AddRange(new byte[] { 0xFF, 0xD0, 0x48, 0xB8 });
        cap.AddRange(BitConverter.GetBytes((long)pWalk));
        cap.AddRange(new byte[] { 0xFF, 0xD0, 0x48, 0xB8 });
        cap.AddRange(BitConverter.GetBytes((long)sizeCell));
        cap.AddRange(new byte[] { 0x48, 0x8B, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3 });
        PutG(CbCaptureOff, cap.ToArray());
        *(nint*)(vtB + 0x48) = G + CbCaptureOff;
        r = Run(big, 300, large: 0);
        *(nint*)(vtB + 0x48) = (nint)pSize;
        Check("native GetSize reused the large block", r.Ret == big && r.A == 0 && r.F == 0);
        nint retInStub = stub + After(stubCode, "FF 50 48");
        int k = Array.IndexOf(captured, retInStub);
        Check("live unwind walks through the stub into the caller", k >= 0 && k + 1 < captured.Length && captured[k + 1] == G + CbThunkOff + 9,
            k < 0 ? $"(stub frame missing; want stub+0x{retInStub - stub:X}; got {string.Join(" ", captured.Take(6).Select(f => f == 0 ? "0" : Math.Abs((long)(f - G)) < 0x10000 ? $"G+{(long)(f - G):X}" : Math.Abs((long)(f - page)) < 0x4000 ? $"P+{(long)(f - page):X}" : $"{f:X}"))})" : $"(next=0x{(k + 1 < captured.Length ? captured[k + 1] : 0):X}, want 0x{G + CbThunkOff + 9:X})");

        long hits = cfg->SmallHits + cfg->LargeHits;
        cfg->Stats = 0;
        r = Run(small, 40);
        Check("stats off: still reused, counters unchanged", r == (small, 0, 0, 0) && cfg->SmallHits + cfg->LargeHits == hits);
        *(nint*)A = vtA2;
        r = Run(small, 40);
        Check("unexpected allocator vtable: original path", r == (nextAlloc, 1, 1, 0));
        *(nint*)A = vtA;
        // The game's holder points to a counting wrapper whose small-block allocator is embedded at +0x90.
        cfg->Stats = 1;
        cfg->WrapperVtable = (ulong)vtW; cfg->WrapperInner = 0x90;
        *(nint*)Wr = vtW; *(nint*)(H + 0x10) = Wr;
        long sh = cfg->SmallHits, lh = cfg->LargeHits;
        r = Run(small, 40);
        Check("wrapper: small block reused through the embedded allocator", r == (small, 0, 0, 0) && cfg->SmallHits == sh + 1, $"{r}");
        r = Run(big, 300, large: 400);
        Check("wrapper: large block reused, GetSize via the embedded allocator's backing", r == (big, 0, 0, 1) && cfg->LargeHits == lh + 1, $"{r}");
        long vm = cfg->VtableMisses;
        *(nint*)A = vtA2;
        r = Run(small, 40);
        Check("wrapper with unexpected inner vtable: original path, counted", r == (nextAlloc, 1, 1, 0) && cfg->VtableMisses == vm + 1, $"{r}");
        *(nint*)A = vtA;
        *(nint*)Wr = vtA2;
        r = Run(small, 40);
        Check("unknown outer vtable: original path, counted", r == (nextAlloc, 1, 1, 0) && cfg->VtableMisses == vm + 2, $"{r}");
        *(nint*)Wr = vtW;
        cfg->Enabled = 0;
        r = Run(small, 40);
        Check("disabled: original path", r == (nextAlloc, 1, 1, 0));
        cfg->Enabled = 1;

        TestCbCommit(cfg, buf, small);

        Check("restore", NativeMem.TryAtomicPatch(site, origSite, jmp, out _));
        r = Run(small, 40);
        Check("restored function frees and allocates", r == (nextAlloc, 1, 1, 0));
    }
}
