using System.Runtime.InteropServices;
using LithiumXIV;

// Functional tests for the patch/stub design, run against copies of the real game code bytes
// (same instructions, same alignment of the patched regions) living in a fake "game image".
internal static unsafe partial class Program
{
    [DllImport("kernel32.dll")] private static extern nint CreateEventW(nint a, int manual, int init, nint name);
    [DllImport("kernel32.dll")] private static extern int SetEvent(nint h);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(nint h, uint ms);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern nint GetModuleHandleW(string n);
    [DllImport("kernel32.dll")] private static extern nint GetProcAddress(nint m, string n);

    private static int failures;
    private static nint G;           // fake game image (64 KB, RWX)
    private static nint page;        // stub page (near G)
    private static int cursor = 0x200;
    private static bool dump;

    private static void Check(string name, bool ok, string detail = "")
    {
        Console.WriteLine($"  [{(ok ? "PASS" : "FAIL")}] {name} {detail}");
        if (!ok) failures++;
    }

    private static nint Alloc(int size) => NativeMem.VirtualAlloc(0, (nuint)size, NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);

    private static byte[] Hex(string s) => s.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(x => Convert.ToByte(x, 16)).ToArray();

    private static void PutG(int off, byte[] code) => NativeMem.CopyToExec(G + off, code);

    private static nint PlaceStub(string name, byte[] code, bool disassemble = true)
    {
        cursor = (cursor + 15) & ~15;
        nint dst = page + cursor;
        NativeMem.CopyToExec(dst, code);
        cursor += code.Length;
        if (dump && disassemble) Dump(name, dst, code);
        return dst;
    }

    private static void Dump(string name, nint addr, byte[] code)
    {
        Console.WriteLine($"----- stub {name} ({code.Length} bytes) -----");
        var dec = Iced.Intel.Decoder.Create(64, code, ip: (ulong)addr);
        var fmt = new Iced.Intel.IntelFormatter();
        var o = new Iced.Intel.StringOutput();
        while (dec.IP < (ulong)addr + (ulong)code.Length)
        {
            dec.Decode(out var ins);
            if (ins.IsInvalid) { Console.WriteLine("  <invalid>"); break; }
            fmt.Format(ins, o);
            Console.WriteLine($"  {ins.IP - (ulong)addr:X3}: {o.ToStringAndReset()}");
        }
    }

    private static int Main(string[] args)
    {
        if (args is ["--resolve-only", var path]) return InspectClient(path);
        dump = args.Contains("--dump");
        // A one-slot hole below a reserved region. This used to be skipped
        // when the scanner queried only the last page in the hole.
        nint gap = NativeMem.VirtualAlloc(0, 0x20000, NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        if (gap == 0 || !NativeMem.VirtualFree(gap, 0, NativeMem.MEM_RELEASE)) return 1;
        nint fence = NativeMem.VirtualAlloc(gap+0x10000, 0x10000, NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        if (fence == 0) return 1;
        var below = NativeMem.AllocBelow(gap+0x20000, (long)gap, 0x4000, NativeMem.PAGE_READWRITE);
        Check("AllocBelow finds the last aligned slot below a reservation", below == gap);
        Check("AllocBelow respects the lower bound", NativeMem.AllocBelow(fence, (long)gap+1, 0x4000, NativeMem.PAGE_READWRITE)==0);
        if (below != 0) NativeMem.VirtualFree(below,0,NativeMem.MEM_RELEASE);
        NativeMem.VirtualFree(fence,0,NativeMem.MEM_RELEASE);
        G = NativeMem.VirtualAlloc(0, 0x10000, NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_EXECUTE_READWRITE);
        page = NativeMem.AllocNear(G, G + 0x10000, 0x4000, NativeMem.PAGE_EXECUTE_READWRITE);
        long dist = Math.Abs((long)page - (long)G);
        Console.WriteLine($"fake image @ {G:X}, stub page @ {page:X} (distance {dist / 1024.0 / 1024.0:F1} MiB)");
        Check("AllocNear within rel32 range", G != 0 && page != 0 && dist < 0x7FE00000);
        if (failures != 0) return 1;

        nint k32 = GetModuleHandleW("kernel32.dll");
        *(nint*)(G + 0x100) = GetProcAddress(k32, "WaitForSingleObject");
        *(nint*)(G + 0x108) = GetProcAddress(k32, "SetEvent");
        Check("resolved Windows event APIs", *(nint*)(G + 0x100) != 0 && *(nint*)(G + 0x108) != 0);
        if (failures != 0) return 1;

        if (args.Contains("--only253") && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("FOPT_GAME_EXE")))
            throw new InvalidOperationException("--only253 requires FOPT_GAME_EXE");
        TestPatterns();
        TestWideRedirect();
        Run253();
        if (args.Contains("--only253")) return failures;
        TestWorkerSpin();
        TestWakeWorkers();
        TestNotifier();
        TestBarrier();
        var stamps = Enumerable.Range(0,101).Select(i=>(long)i*(i+1)/2).Append(-1L).ToArray();
        var stat = FrameStats.Compute(stamps,101,1000);
        Check("frame percentiles", stat.P95==95 && stat.P99==99 && stat.Max==100);
        Check("throughput uses elapsed time", Math.Abs(stat.Fps-100000d/5050)<1e-8);
        Check("one interval", FrameStats.Compute(new long[]{10,20},2,1000)==(100,10,10,10,0,0));
        Check("2511 completed intervals only", stat.Over60==84 && stat.Over50==80);
        var edges=FrameStats.Compute(new long[]{0,50,101,161,222,9999},5,3000);
        Check("2511 exact 60 and 50 Hz budgets excluded",edges.Over60==3 && edges.Over50==1);
        Check("2511 disabled spin retains no reported duration",FrameStats.SpinMicros(0,148938,2978.8)==0);
        Check("2511 iteration and uncalibrated modes",FrameStats.SpinMicros(1,0,2978)==-1 && FrameStats.SpinMicros(1,800,0)==-1);
        Check("2511 TSC rounding",FrameStats.SpinMicros(1,74469,2978.8)==25 && FrameStats.SpinMicros(1,148938,2978.8)==50);
        try { FrameStats.Compute(new long[]{10,9},2,1000); Check("non-monotone",false); }
        catch(ArgumentException){ Check("non-monotone",true); }
        TestFontMap();
        TestWakeChain();
        TestWakeChain(2);
        *(int*)(page+0x1D0)=1;
        TestWakeChain();
        TestWakeChain(2);
        *(int*)(page+0x1D0)=0;
        TestTscSpin();
        TestUnwindAndCbReuse();

        Console.WriteLine(failures == 0 ? "\nALL TESTS PASSED" : $"\n{failures} TEST(S) FAILED");
        return failures == 0 ? 0 : 1;
    }

    // ------------------------------------------------------------------------------------------------------------
    // 1B: worker parked inside the spin stub while the plugin unloads (this is what crashed the game)
    // ------------------------------------------------------------------------------------------------------------
    private static byte[] BuildF1()
    {
        const int regionOff = 0x1010;
        var region = Hex("B8 FF FF FF FF F0 0F C1 46 38 83 F8 01 75 11 48 8B 4E 40 BA FF FF FF FF FF 15 3A A4 0A 02");
        int disp = (int)((G + 0x100) - (G + regionOff + 30));
        BitConverter.GetBytes(disp).CopyTo(region, 26);

        var f = new List<byte>();
        f.AddRange(Hex("56 55 48 83 EC 28 48 89 CE 48 89 D5")); // push rsi; push rbp; sub rsp,0x28; mov rsi,rcx; mov rbp,rdx
        while (f.Count < regionOff - 0x1000) f.Add(0x90);
        f.AddRange(region);
        f.AddRange(Hex("66 90 48 83 C4 28 5D 5E C3"));          // xchg ax,ax; add rsp,0x28; pop rbp; pop rsi; ret
        return f.ToArray();
    }

    private static void TestWorkerSpin()
    {
        Console.WriteLine("\n== 1B worker parked in WaitForSingleObject while the patch is restored ==");
        PutG(0x1000, BuildF1());
        nint region = G + 0x1010;
        byte[] origRegion = new byte[30];
        Marshal.Copy(region, origRegion, 0, 30);

        nint spinCfg = page + 0x40;
        var cfg = (WorkerSpinConfig*)spinCfg;
        cfg->Enabled = 1; cfg->SpinIterations = 4000;
        cfg->QueueHeadAddr = (ulong)(G + 0x120); cfg->QueueTailAddr = (ulong)(G + 0x124);
        cfg->WaitForSingleIat = (ulong)(G + 0x100);

        // ---------- baseline: unpatched code ----------
        {
            nint w0 = Alloc(0x100), c0 = Alloc(0x40);
            nint ev0 = CreateEventW(0, 0, 0, 0);
            *(int*)(w0 + 0x38) = 1; *(nint*)(w0 + 0x40) = ev0;
            long r0 = -1;
            var t0 = new Thread(() => r0 = ((delegate* unmanaged<nint, nint, nint>)(G + 0x1000))(w0, c0)) { IsBackground = true };
            t0.Start(); Thread.Sleep(200);
            Check("baseline: unpatched worker parks in WaitForSingleObject", t0.IsAlive);
            SetEvent(ev0);
            Check("baseline: unpatched worker resumes", t0.Join(3000));
            Check("baseline: returned WAIT_OBJECT_0", (int)r0 == 0);
        }

        // ---------- NEW design ----------
        nint stub = PlaceStub("WorkerSpin", StubBuilders.BuildWorkerSpinStub((ulong)spinCfg, (ulong)page, (ulong)(region + 30), (ulong)(page+0x1D0)));
        var jmp = NativeMem.MakeJmpRel32(region, stub, out bool inRange);
        Check("jmp rel32 in range", inRange);
        Check("wrong expected bytes are rejected", !NativeMem.TryAtomicPatch(region, jmp, jmp, out _) && NativeMem.VerifyBytes(region, origRegion));
        Check("atomic patch applied", NativeMem.TryAtomicPatch(region, jmp, origRegion[..5], out var old));
        Check("patched bytes differ from original", !old.SequenceEqual(jmp));

        nint w = Alloc(0x100), canary = Alloc(0x40);
        nint ev = CreateEventW(0, 0, 0, 0);
        *(int*)(w + 0x38) = 1; *(nint*)(w + 0x40) = ev;
        long res = -1;
        var t = new Thread(() => res = ((delegate* unmanaged<nint, nint, nint>)(G + 0x1000))(w, canary)) { IsBackground = true };
        t.Start();
        Check("worker entered the stub's kernel wait path", SpinWait.SpinUntil(() => Volatile.Read(ref cfg->KernelSleeps) == 1, 3000) && t.IsAlive);
        cfg->Enabled = 0;
        cfg->ForceExitSpin = 1;
        Check("restore original bytes atomically while worker is parked", NativeMem.TryAtomicPatch(region, origRegion[..5], jmp, out _));
        // verify the whole region equals the original again
        var now = new byte[30]; Marshal.Copy(region, now, 0, 30);
        Check("region == original after restore", now.SequenceEqual(origRegion));
        SetEvent(ev);
        Check("worker resumed and left cleanly", t.Join(3000));
        Check("canary memory untouched", *(int*)(canary + 0x11) == 0);
        Check("returned WAIT_OBJECT_0", (int)res == 0, $"(eax={(int)res})");

        // normal operation after restore (unpatched original code path)
        *(int*)(w + 0x38) = 1;
        res = -1;
        t = new Thread(() => res = ((delegate* unmanaged<nint, nint, nint>)(G + 0x1000))(w, canary)) { IsBackground = true };
        t.Start(); Thread.Sleep(200);
        Check("original code parks worker again", t.IsAlive);
        SetEvent(ev);
        Check("original code resumes worker", t.Join(3000));

    }

    // ------------------------------------------------------------------------------------------------------------
    // 1A: WakeWorkers function replacement (+ ForceExitSpin reset, fallback trampoline, restore)
    // ------------------------------------------------------------------------------------------------------------
    private static void TestWakeWorkers()
    {
        Console.WriteLine("\n== 1A WakeWorkers stub ==");
        var fn = Hex("48 89 5C 24 08 57 48 83 EC 20 33 DB 48 8B F9 39 59 10 76 47 0F 1F 40 00 0F 1F 84 00 00 00 00 00 " +
                     "48 8B 4F 08 48 8B 0C D9 0F B6 41 35 84 C0 75 24 33 C0 F0 0F C1 41 38 83 F8 02 73 18 B8 01 00 00 " +
                     "00 F0 0F C1 41 38 85 C0 75 0A 48 8B 49 40 FF 15 74 95 0A 02 FF C3 3B 5F 10 72 C5 48 8B 5C 24 30 " +
                     "48 83 C4 20 5F C3");
        Check("function copy has expected shape", fn.Length == 0x66 && fn[0x4E] == 0xFF && fn[0x4F] == 0x15, $"(len=0x{fn.Length:X})");
        int disp = (int)((G + 0x108) - (G + 0x2000 + 0x4E + 6));
        BitConverter.GetBytes(disp).CopyTo(fn, 0x50);
        PutG(0x2000, fn);
        nint target = G + 0x2000;

        const int N = 14;
        nint tq = Alloc(0x40), arr = Alloc(N * 8);
        var evs = new nint[N]; var ws = new nint[N];
        for (int i = 0; i < N; i++)
        {
            evs[i] = CreateEventW(0, 0, 0, 0);
            ws[i] = Alloc(0x80);
            *(nint*)(ws[i] + 0x40) = evs[i];
            ((nint*)arr)[i] = ws[i];
        }
        *(nint*)(tq + 8) = arr; *(int*)(tq + 0x10) = N;

        int Run()
        {
            for (int i = 0; i < N; i++) *(int*)(ws[i] + 0x38) = 0;
            ((delegate* unmanaged<nint, void>)target)(tq);
            int signaled = 0;
            for (int i = 0; i < N; i++) if (WaitForSingleObject(evs[i], 0) == 0) signaled++;
            return signaled;
        }

        Check("original wakes all 14", Run() == N);

        var wake = (WakeWorkersConfig*)(page + 0x000);
        var spin = (WorkerSpinConfig*)(page + 0x040);
        byte[] origBytes = new byte[5]; Marshal.Copy(target, origBytes, 0, 5);
        nint tramp = PlaceStub("WakeTrampoline", NativeMem.BuildTrampolineBytes(target, origBytes));
        wake->Enabled = 1; wake->MaxActiveWorkers = 6; wake->OrigTrampoline = (ulong)tramp;
        wake->SetEventIatAddr = (ulong)(G + 0x108);
        nint stub = PlaceStub("WakeWorkers", StubBuilders.BuildWakeWorkersStub((ulong)wake, (ulong)spin, (ulong)(page+0x1D0)));
        var jmp = NativeMem.MakeJmpRel32(target, stub, out _);
        Check("atomic jmp patch", NativeMem.TryAtomicPatch(target, jmp, null, out _));

        spin->ForceExitSpin = 1;
        int s1 = Run();
        Check("stub (max 6) wakes exactly 6", s1 == 6, $"(got {s1})");
        Check("ForceExitSpin reset to 0 by WakeWorkers", spin->ForceExitSpin == 0);
        Check("stats counted", wake->TotalCalls == 1 && wake->SetEventCalls == 6, $"(calls={wake->TotalCalls}, setevent={wake->SetEventCalls})");

        var mode = (int*)(page+0x1D0);
        mode[0] = 1;
        Check("CAS still signals sleeping workers", Run() == 6);
        for(int i=0;i<N;i++) *(int*)(ws[i]+0x38)=i<3 ? 1 : i==3 ? 2 : 0;
        *(byte*)(ws[1]+0x35)=1;
        ((delegate* unmanaged<nint, void>)target)(tq);
        Check("CAS only counts eligible active transitions", *(long*)(mode+2)==2);
        Check("CAS skips disabled worker and preserves saturation", *(int*)(ws[0]+0x38)==2 && *(int*)(ws[1]+0x38)==1 && *(int*)(ws[2]+0x38)==2 && *(int*)(ws[3]+0x38)==2);
        bool signalledCorrectly = true;
        for(int i=0;i<N;i++) signalledCorrectly &= (WaitForSingleObject(evs[i],0)==0)==(i>=4 && i<7);
        Check("CAS mixed batch signals exactly three sleepers",signalledCorrectly);
        *(byte*)(ws[1]+0x35)=0;
        foreach (int direct in new[]{1,2})
        foreach (int cap in new[]{1,2,3,6,14,16})
        {
            wake->ChainEnabled = direct;
            wake->MaxActiveWorkers = cap;
            wake->ChainPending = 0;
            int expected = Math.Min(N,cap);
            int got = Run();
            Check($"relay direct={direct} cap={cap} signals and tokens", got==Math.Min(direct,expected) && wake->ChainPending==expected-got);
        }
        wake->ChainEnabled = wake->ChainPending = 0;
        wake->MaxActiveWorkers = 6;
        mode[0]=0;
        wake->Enabled = 0;
        Check("disabled -> trampoline runs the ORIGINAL function (14)", Run() == N);

        Check("atomic restore", NativeMem.TryAtomicPatch(target, origBytes, jmp, out _));
        Check("restored function wakes 14", Run() == N);
    }

    // ------------------------------------------------------------------------------------------------------------
    // 2: notifier loops (loop1 region @ 8-aligned, loop2 region @ addr%8==2 exactly like the game)
    // ------------------------------------------------------------------------------------------------------------
    private static int rebuilds;
    private static nint nodesBase;
    private static nint arr1Mem, arr2Mem;
    private static NotifierCompactConfig* ncfg;
    private const int NODES = 100;

    private static void RebuildCb()
    {
        rebuilds++;
        int c1 = 0, c2 = 0;
        for (int i = 0; i < NODES; i++)
        {
            nint n = nodesBase + i * 0x40;
            if ((i & 1) == 0) ((nint*)arr1Mem)[c1++] = n; else ((nint*)arr2Mem)[c2++] = n;
        }
        ncfg->ActiveLoop1Count = c1; ncfg->ActiveLoop2Count = c2; ncfg->TotalListCount = NODES; ncfg->Dirty = 0;
    }

    private static void TestNotifier()
    {
        Console.WriteLine("\n== 2 Notifier compact loops ==");
        var loop1 = Hex("48 8B 1D 19 9B 6D 02 48 85 DB 74 12 48 8B 03 48 8B CB FF 50 10 48 8B 5B 10 48 85 DB 75 EE");
        var loop2 = Hex("48 8B 1D FF 96 6D 02 48 85 DB 74 14 66 90 48 8B 03 48 8B CB FF 50 08 48 8B 5B 10 48 85 DB 75 EE");
        nint r1 = G + 0x3010, r2 = G + 0x3102;
        BitConverter.GetBytes((int)((G + 0x110) - (r1 + 7))).CopyTo(loop1, 3);
        BitConverter.GetBytes((int)((G + 0x110) - (r2 + 7))).CopyTo(loop2, 3);

        // push rbx; sub rsp,0x20; <region>; add rsp,0x20; pop rbx; ret
        PutG(0x300B, Hex("53 48 83 EC 20")); PutG(0x3010, loop1); PutG(0x3010 + 30, Hex("48 83 C4 20 5B C3"));
        PutG(0x30FD, Hex("53 48 83 EC 20")); PutG(0x3102, loop2); PutG(0x3102 + 32, Hex("48 83 C4 20 5B C3"));
        PutG(0x3200, Hex("FF 41 24 C3")); // vfunc[1]: ++[rcx+0x24]
        PutG(0x3210, Hex("FF 41 20 C3")); // vfunc[2]: ++[rcx+0x20]

        nint vtbl = Alloc(0x20);
        ((nint*)vtbl)[1] = G + 0x3200; ((nint*)vtbl)[2] = G + 0x3210;
        nodesBase = Alloc(NODES * 0x40);
        for (int i = 0; i < NODES; i++)
        {
            nint n = nodesBase + i * 0x40;
            *(nint*)n = vtbl;
            *(nint*)(n + 0x10) = i + 1 < NODES ? n + 0x40 : 0;
        }
        *(nint*)(G + 0x110) = nodesBase;

        void RunLoop1() => ((delegate* unmanaged<void>)(G + 0x300B))();
        void RunLoop2() => ((delegate* unmanaged<void>)(G + 0x30FD))();
        int Sum(int off, int parity)
        {
            int s = 0;
            for (int i = 0; i < NODES; i++) if (parity < 0 || (i & 1) == parity) s += *(int*)(nodesBase + i * 0x40 + off);
            return s;
        }

        RunLoop1(); RunLoop2();
        Check("original loops visit all nodes", Sum(0x20, -1) == NODES && Sum(0x24, -1) == NODES);

        ncfg = (NotifierCompactConfig*)(page + 0x80);
        arr1Mem = Alloc(NODES * 8); arr2Mem = Alloc(NODES * 8);
        ncfg->Enabled = 0; ncfg->Dirty = 1;
        ncfg->HeadPtrAddr = (ulong)(G + 0x110);
        RebuildCallbackDelegate keep = RebuildCb;
        ncfg->RebuildCallbackPtr = (ulong)Marshal.GetFunctionPointerForDelegate(keep);
        ncfg->ActiveLoop1Ptr = (ulong)arr1Mem; ncfg->ActiveLoop2Ptr = (ulong)arr2Mem;

        nint s1 = PlaceStub("NotifierLoop1", StubBuilders.BuildNotifierCompactStub((ulong)ncfg, true, (ulong)(r1 + 30)));
        nint s2 = PlaceStub("NotifierLoop2", StubBuilders.BuildNotifierCompactStub((ulong)ncfg, false, (ulong)(r2 + 32)));
        var j1 = NativeMem.MakeJmpRel32(r1, s1, out _);
        var j2 = NativeMem.MakeJmpRel32(r2, s2, out _);
        Check("patch loop1 (5 bytes @ 8-aligned)", NativeMem.TryAtomicPatch(r1, j1, null, out var o1));
        Check("patch loop2 (5 bytes @ addr%8==2)", NativeMem.TryAtomicPatch(r2, j2, null, out var o2));

        RunLoop1(); RunLoop2();
        Check("Enabled=0 -> stub walks the original list (all nodes)", Sum(0x20, -1) == 2 * NODES && Sum(0x24, -1) == 2 * NODES);

        ncfg->Enabled = 1;
        RunLoop1(); RunLoop2(); RunLoop1(); RunLoop2();
        Check("rebuild callback called once (Dirty cleared)", rebuilds == 1, $"(rebuilds={rebuilds})");
        Check("loop1 visits only even nodes", Sum(0x20, 0) == 2 * (NODES / 2) + 2 * (NODES / 2) && Sum(0x20, 1) == 2 * (NODES / 2),
              $"(even={Sum(0x20, 0)}, odd={Sum(0x20, 1)})");
        Check("loop2 visits only odd nodes", Sum(0x24, 1) == 2 * (NODES / 2) + 2 * (NODES / 2) && Sum(0x24, 0) == 2 * (NODES / 2),
              $"(even={Sum(0x24, 0)}, odd={Sum(0x24, 1)})");

        int before = Sum(0x20, -1);
        ncfg->ActiveLoop1Count = -1;
        RunLoop1();
        Check("array overflow takes the full-list path", Sum(0x20, -1) == before + NODES);

        before = Sum(0x24, -1);
        ncfg->Walking = 1;
        ncfg->Dirty = 1;
        RunLoop2();
        Check("recursive walk uses the list without touching the outer snapshot", Sum(0x24, -1) == before + NODES && ncfg->Dirty == 1 && ncfg->Walking == 1 && rebuilds == 1);
        ncfg->Walking = 0;

        PutG(0x3220, Hex("48 89 C8 C3"));            // fake leave routine returns its rcx argument
        *(nint*)(G + 0x118) = G + 0x3220;
        nint insert = PlaceStub("NotifierInsertExit", StubBuilders.BuildNotifierInsertExitStub((ulong)ncfg, (ulong)(G + 0x118)));
        nint remove = PlaceStub("NotifierRemoveExit", StubBuilders.BuildNotifierRemoveExitStub((ulong)ncfg, (ulong)ncfg, (ulong)(G + 0x3220)));
        // Model the three possible inputs at Remove+0x62. A managed call by
        // itself does not define ZF. CMP followed by JMP sets it explicitly.
        PutG(0x3250, Hex("48 39 D1")); // cmp rcx,rdx
        PutG(0x3253, NativeMem.MakeJmpRel32(G + 0x3253, remove, out _));
        nint Remove(nint next, bool detached = false) =>
            ((delegate* unmanaged<nint, nint, nint>)(G + 0x3250))(next, detached ? 1 : 0);
        ncfg->ActiveLoop1Count = NODES / 2;
        ncfg->Dirty = 0;
        int cleanBuilds = rebuilds;
        Check("detached removal restores the lock without invalidating", Remove(0, true) == (nint)ncfg && ncfg->Dirty == 0);
        RunLoop1();
        Remove(0, true);
        RunLoop2();
        Check("detached removals before both walks do not rebuild", rebuilds == cleanBuilds);
        Check("tail or sole node invalidates", Remove(0) == (nint)ncfg && ncfg->Dirty == 1);
        Remove(0, true);
        Check("detached removal preserves a pending invalidation", ncfg->Dirty == 1);
        RunLoop1(); RunLoop2();
        Check("a real removal rebuilds once across both walks", rebuilds == cleanBuilds + 1);
        Check("head or middle removal tests the entire next pointer",
            Remove((nint)1 << 32) == (nint)ncfg && ncfg->Dirty == 1);

        // The first vfunc unlinks the next node during the walk, then goes through the native dirty marker.
        nint alternateVtable = Alloc(0x20);
        ((nint*)alternateVtable)[2] = G + 0x3230;
        *(nint*)nodesBase = alternateVtable;
        PutG(0x3230, Hex("FF 41 20 48 8B 41 10 48 8B 40 10 48 89 41 10"));
        PutG(0x323F, NativeMem.MakeJmpRel32(G + 0x323F, insert, out _));
        for (int i = 0; i < NODES; i++) ((nint*)arr1Mem)[i] = nodesBase + i * 0x40;
        ncfg->ActiveLoop1Count = NODES;
        ncfg->Dirty = 0;
        before = Sum(0x20, -1);
        int removedCount = *(int*)(nodesBase + 0x40 + 0x20);
        RunLoop1();
        Check("mutation abandons the snapshot and resumes at the live next link",
            ncfg->Dirty == 1 && ncfg->Walking == 0 && Sum(0x20, -1) == before + NODES - 1 && *(int*)(nodesBase + 0x40 + 0x20) == removedCount);
        *(nint*)nodesBase = vtbl;
        *(nint*)(nodesBase + 0x10) = nodesBase + 0x40;

        ncfg->Enabled = 0;
        ncfg->RebuildCallbackPtr = 0;
        ncfg->ActiveLoop1Ptr = ncfg->ActiveLoop2Ptr = 0;
        before = Sum(0x20, -1);
        RunLoop1();
        Check("disabled stub can still run after its arrays and callback are detached", Sum(0x20, -1) == before + NODES);
        Check("restore loop2", NativeMem.TryAtomicPatch(r2, o2, j2, out _));
        Check("restore loop1", NativeMem.TryAtomicPatch(r1, o1, j1, out _));
        before = Sum(0x20, -1);
        RunLoop1();
        Check("original loop1 works after restore", Sum(0x20, -1) == before + NODES);
        GC.KeepAlive(keep);
    }

    private delegate void RebuildCallbackDelegate();

    // ------------------------------------------------------------------------------------------------------------
    // 1C: call-target patch of "call Sleep0"
    // ------------------------------------------------------------------------------------------------------------
    private static void TestBarrier()
    {
        Console.WriteLine("\n== 1C idle barrier Sleep0 call-target patch ==");
        PutG(0x4000, Hex("48 83 EC 28 90 90 90 90 E8 00 00 00 00 48 83 C4 28 C3"));
        nint callSite = G + 0x4008;
        nint sleep0 = G + 0x4100;
        PutG(0x4100, Hex("B8 07 00 00 00 C3"));
        Marshal.WriteInt32(callSite + 1, (int)(sleep0 - (callSite + 5)));

        int Call() => (int)((delegate* unmanaged<nint>)(G + 0x4000))();
        var spin = (WorkerSpinConfig*)(page + 0x40);
        Check("original call returns 7", Call() == 7);

        nint stub = PlaceStub("BarrierSleep", StubBuilders.BuildBarrierSleepStub((ulong)spin, (ulong)sleep0, (ulong)(page + 0x1C8)));
        spin->ForceExitSpin = 0; spin->BarrierCalls = 0;
        var newRel = BitConverter.GetBytes((int)(stub - (callSite + 5)));
        var oldRel = BitConverter.GetBytes((int)(sleep0 - (callSite + 5)));
        Check("atomic rel32 patch", NativeMem.TryAtomicPatch(callSite + 1, newRel, oldRel, out _));
        Check("patched call still returns 7 (tail-jumps to Sleep0)", Call() == 7);
        Check("ForceExitSpin set + counted", spin->ForceExitSpin == 1 && spin->BarrierCalls == 1);
        var wait = (int*)(page + 0x1C8);
        wait[0] = 1; wait[1] = 0;
        Check("already waiting yields", Call() == 7 && wait[1] == 0);
        spin->ForceExitSpin = 0;
        Check("first wait only pauses", Call() == 0 && wait[1] == 1 && spin->ForceExitSpin == 1);
        Check("second wait yields", Call() == 7 && spin->BarrierCalls == 3 && wait[1] == 1);
        spin->ForceExitSpin = 0;
        Check("next wake rearms first pause", Call() == 0 && wait[1] == 2);
        wait[0] = 0; spin->ForceExitSpin = 0;
        Check("off yields immediately", Call() == 7 && wait[1] == 2);
        Check("atomic restore", NativeMem.TryAtomicPatch(callSite + 1, oldRel, newRel, out _));
        spin->ForceExitSpin = 0;
        Check("restored call returns 7 and leaves flag alone", Call() == 7 && spin->ForceExitSpin == 0);
    }

    private static void TestFontMap()
    {
        Console.WriteLine("\n== 3 Font-map live bucket fast path ==");
        nint map = Alloc(0x80), buckets = Alloc(0x400), sentinel = Alloc(0x20);
        nint oldNode = Alloc(0x20), newNode = Alloc(0x20);
        nint headNode = Alloc(0x20), middleNode = Alloc(0x20), otherBucketNode = Alloc(0x20);
        uint key = 0x5B57;
        const int Mask = 31;
        static nint BucketFor(nint table, uint codepoint, int mask)
        {
            ulong hash = 0xCBF29CE484222325;
            foreach (byte value in BitConverter.GetBytes(codepoint)) hash = unchecked((hash ^ value) * 0x100000001B3);
            return table + (int)(hash & (uint)mask) * 16;
        }

        nint bucket = BucketFor(buckets, key, Mask);
        for (int i = 0; i < 2 * (Mask + 1); i++) ((nint*)buckets)[i] = sentinel;
        *(nint*)(map + 8) = sentinel;
        *(nint*)(map + 0x18) = buckets;
        *(ulong*)(map + 0x30) = Mask;
        *(nint*)(map + 0x40) = newNode;
        *(uint*)(oldNode + 0x10) = *(uint*)(newNode + 0x10) = key;
        *(nint*)bucket = *(nint*)(bucket + 8) = oldNode;

        // Fake original: return the map's test node and mark the output as newly inserted.
        PutG(0x5000, Hex("48 89 5C 24 10 48 8B 41 40 48 89 02 C6 42 08 01 48 89 D0 C3"));
        nint target = G + 0x5000;
        byte[] original = Hex("48 89 5C 24 10");
        var cfg = (FontMapConfig*)(page + 0xE0);
        cfg->Enabled = FontMapConfig.FullBucket;
        cfg->HashPrefixTable = (ulong)PlaceStub("FontHashPrefixTable", StubBuilders.BuildFontHashPrefixTable(), disassemble: false);
        cfg->OrigTrampoline = (ulong)PlaceStub("FontTrampoline", NativeMem.BuildTrampolineBytes(target, original));
        nint stub = PlaceStub("FontMap", StubBuilders.BuildFontMapStub((ulong)cfg));
        var jump = NativeMem.MakeJmpRel32(target, stub, out _);
        Check("patch font entry", NativeMem.TryAtomicPatch(target, jump, original, out _));

        (nint Node, byte Inserted, bool ResultPointer) Lookup(uint codepoint)
        {
            byte* result = stackalloc byte[16];
            nint returned = ((delegate* unmanaged<nint, byte*, uint*, nint>)target)(map, result, &codepoint);
            return (*(nint*)result, result[8], returned == (nint)result);
        }

        Check("BMP hit finds the correct bucket and returns an existing node", Lookup(key) == (oldNode, 0, true));
        *(nint*)bucket = *(nint*)(bucket + 8) = newNode;
        NativeMem.VirtualFree(oldNode, 0, NativeMem.MEM_RELEASE);
        Check("same map and key after node replacement reads the new live node", Lookup(key) == (newNode, 0, true));
        *(nint*)bucket = headNode;
        *(nint*)(newNode + 8) = middleNode;
        *(nint*)(middleNode + 8) = headNode;
        *(nint*)(headNode + 8) = otherBucketNode;
        *(uint*)(headNode + 0x10) = key + 2;
        *(uint*)(middleNode + 0x10) = key;
        *(uint*)(otherBucketNode + 0x10) = key;
        *(uint*)(newNode + 0x10) = key + 1;
        Check("collision returns a matching middle node", Lookup(key) == (middleNode, 0, true));
        *(uint*)(middleNode + 0x10) = key + 3;
        *(uint*)(headNode + 0x10) = key;
        Check("collision returns a matching head node", Lookup(key) == (headNode, 0, true));

        cfg->Enabled = FontMapConfig.TailOnly;
        Check("tail-only comparison mode falls back on a chain hit", Lookup(key) == (newNode, 1, true));
        cfg->Enabled = FontMapConfig.FullBucket;
        *(uint*)(headNode + 0x10) = key + 2;
        Check("absent key falls back without following the head into another bucket", Lookup(key) == (newNode, 1, true));
        *(nint*)bucket = *(nint*)(bucket + 8) = sentinel;
        Check("empty bucket goes to the original function", Lookup(key) == (newNode, 1, true));
        Check("absent wide key goes to the original function", Lookup(0x20000) == (newNode, 1, true));
        uint wideKey = 0xFEDCBA98;
        nint wideBucket = BucketFor(buckets, wideKey, Mask);
        *(nint*)wideBucket = headNode;
        *(nint*)(wideBucket + 8) = newNode;
        *(nint*)(newNode + 8) = headNode;
        *(uint*)(headNode + 0x10) = wideKey;
        Check("full-width hash finds an existing key behind a bucket collision", Lookup(wideKey) == (headNode, 0, true));
        cfg->Enabled = FontMapConfig.TailOnly;
        Check("tail-only comparison mode sends wide keys to the original function", Lookup(wideKey) == (newNode, 1, true));
        cfg->Enabled = FontMapConfig.FullBucket;
        Check("font hit and fallback statistics", cfg->Hits == 5 && cfg->ChainHits == 3 && cfg->Misses == 5 && cfg->WideLookups == 3 && cfg->WideFallbacks == 2);

        bool wideHashesMatch = true;
        for (uint i = 0; i < 1024; i++)
        {
            uint value = unchecked(0xFEDCBA98 + i * 0x081923F1);
            if (value <= ushort.MaxValue) continue;
            nint liveBucket = BucketFor(buckets, value, Mask);
            *(nint*)liveBucket = *(nint*)(liveBucket + 8) = headNode;
            *(uint*)(headNode + 0x10) = value;
            wideHashesMatch &= Lookup(value) == (headNode, 0, true);
            *(nint*)liveBucket = *(nint*)(liveBucket + 8) = sentinel;
        }
        Check("wide-key table hashes agree with bytewise FNV-1a across 1024 keys", wideHashesMatch);

        nint rebuiltBuckets = Alloc(0x400);
        for (int i = 0; i < 2 * (Mask + 1); i++) ((nint*)rebuiltBuckets)[i] = sentinel;
        nint rebuiltBucket = BucketFor(rebuiltBuckets, key, Mask / 2);
        *(nint*)rebuiltBucket = *(nint*)(rebuiltBucket + 8) = headNode;
        *(uint*)(headNode + 0x10) = key;
        *(nint*)(map + 0x18) = rebuiltBuckets;
        *(ulong*)(map + 0x30) = Mask / 2;
        NativeMem.VirtualFree(buckets, 0, NativeMem.MEM_RELEASE);
        Check("rehash uses the current bucket table and mask", Lookup(key) == (headNode, 0, true));

        cfg->Enabled = FontMapConfig.Disabled;
        Check("disabled font path preserves the original ABI", Lookup(key) == (newNode, 1, true) && cfg->Misses == 5);
        Check("restore font entry", NativeMem.TryAtomicPatch(target, original, jump, out _) && Lookup(key) == (newNode, 1, true));
    }
}
