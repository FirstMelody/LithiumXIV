using System.Diagnostics;
using System.Runtime.InteropServices;

namespace LithiumXIV;

// Only compiled into PluginTest. Exercise the real compatibility and write checks
// on two separate, never executed, synthetic windows in a private allocation.
internal sealed partial class Compatibility
{
    internal static Compatibility LodFixture(byte[] window)
    {
        var result = new Compatibility();
        result.Check(new Site("Finish", "LOD", 0x100, window.Length), window, null);
        result.Check(new Site("Sample", "LOD", 0x200, window.Length), window, null);
        return result;
    }
}

public sealed unsafe partial class Plugin
{
    private static int passed;
    private static void Check(string label, bool success)
    {
        if (!success) throw new InvalidOperationException(label);
        Console.WriteLine("[PASS] " + label);
        passed++;
    }

    private Plugin(nint sharedImage = 0, int size = 4096)
    {
        commandManager = new();
        chatGui = new();
        log = new();
        framework = new();
        client = new();
        objects = new();
        party = new();
        targets = new();
        conditions = new();
        rebuildDelegate = RebuildCompactArrays;
        imageSize = size;
        if (sharedImage != 0)
        {
            gameBase = sharedImage;
            if (size != 4096) return; // client image test runs the real installer
            if (!AllocStubPage("test", gameBase + 0x40)) throw new OutOfMemoryException();
            if (crowd == null) crowd = (byte*)AllocateData(ArenaBytes);
            return;
        }
        gameBase = NativeMem.VirtualAlloc(0, (nuint)imageSize, NativeMem.MEM_RESERVE | NativeMem.MEM_COMMIT, NativeMem.PAGE_READWRITE);
        if (gameBase == 0 || !AllocStubPage()) throw new OutOfMemoryException();
        crowd = (byte*)NativeMemory.AllocZeroed(ArenaBytes);
    }

    public static void Main()
    {
        var p = new Plugin();
        try
        {
            TestResidentReload();
            TestClientInstall();
            p.TestStubLayout();
            p.TestClock();
            p.TestCommands();
            p.TestLodPair();
            Console.WriteLine($"PASS {passed} plugin tests");
        }
        finally
        {
            p.EndWindow();
            NativeMemory.Free(p.crowd);
            NativeMem.VirtualFree(p.stubPage, 0, NativeMem.MEM_RELEASE);
            NativeMem.VirtualFree(p.gameBase, 0, NativeMem.MEM_RELEASE);
        }
    }

    [DllImport("kernel32.dll")] private static extern void InitializeCriticalSection(nint address);
    [DllImport("kernel32.dll")] private static extern void DeleteCriticalSection(nint address);

    private void TestStubLayout()
    {
        // Exercise the actual page layout. A diagnostic build once moved the
        // unwind cursor into the same space it had reserved for counters.
        int metadata = StubPageSize - 0x1000;
        nint entry = PlaceCode([0xC3]);
        var preceding = new ReadOnlySpan<byte>((void*)stubPage, metadata);
        byte[] snapshot = preceding.ToArray();
        string? error = unwind!.Add(entry, 1, NoUnwind, 0);
        Check("unwind records leave code and diagnostics untouched",
            error == null && preceding.SequenceEqual(snapshot));
        Check("unwind records start in the final page",
            CodeEndOff <= metadata && *(byte*)(stubPage + metadata) == 1);

        int saved = stubCursor;
        stubCursor = CodeEndOff;
        bool rejected = false;
        try { PlaceCode([0xC3]); }
        catch (InvalidOperationException) { rejected = true; }
        finally { stubCursor = saved; }
        Check("code cannot overwrite the first unwind record",
            rejected && *(byte*)(stubPage + metadata) == 1);
    }

    private void TestClock()
    {
        var start = new ClockSample(1, 0, 100, 0);
        long dt = Stopwatch.Frequency / 100;
        var end = new ClockSample(1, dt, 30_000_100, dt);
        Check("clock calibration uses elapsed interval", Math.Abs(ClockRate(start, end) - 3000) < 0.01);
        Check("short installation rejected", ClockRate(start, new(1, dt/5, 6_000_100, dt/5)) == 0);
        Check("preempted read rejected", ClockRate(start, end with { After = dt + dt/100 }) == 0);
        Check("non-increasing counter rejected", ClockRate(start, end with { Cycles = 100 }) == 0);
        Check("implausible frequency rejected", ClockRate(start, end with { Cycles = 500_000_100 }) == 0);
        Check("missing clock uses iterations", CalibrateTsc(default) == 0);
        var sample = BeginCalibration();
        Check("clock reader in stub arena", sample.Reader >= stubPage && sample.Reader < stubPage + CodeEndOff);
        Check("live clock calibrated", CalibrateTsc(sample) is > 100 and < 10000);
    }

    private void TestCommands()
    {
        wakeHookActive = spinHookActive = barrierHookActive = cbHookActive = cbCommitActive = true;
        gatherActive = poseActive = singleActive = fontHookActive = true;
        copyAvailable = 1;
        tscPerMicro = 3000;
        wakeCfg->MaxActiveWorkers = 6;
        wakeCfg->ChainEnabled = 1;
        spinCfg->SpinTicks = 75000;
        spinCfg->SpinIterations = 4000;
        cbCfg->StashEnabled = 1;
        SetAllEnabled(true);
        wakeCfg->TotalCalls = wakeCfg->SetEventCalls = wakeCfg->ChainWakes = 1200;
        cbCfg->StashTakes = 44;
        HandleCommand("bench 5");
        var window = measuring ?? throw new Exception("No benchmark");
        foreach (string arg in new[] { "workers 17", "workers 6", "spin invalid", "spin 25", "chain on",
            "notifier paired", "lod on", "copy bind", "cb stash on", "status", "help", "all on" })
        {
            HandleCommand(arg);
            Check(arg + " preserves benchmark", measuring == window);
        }
        Check("unchanged settings preserve counters", wakeCfg->TotalCalls == 1200 && cbCfg->StashTakes == 44);
        window.N = 2;
        window.Ticks[1] = Stopwatch.Frequency / 60;
        string formatted = FormatReport(window);
        TestGatherReport(window.Settings);
        Check("report includes effective settings", new[] { " smallInsert=0", " smallRadix=0", " cb=1", " stash=1", $" font={FontMapConfig.FullBucket}", " single=1",
            " pose=1", " lod=0", " cull=0", " copy=1" }.All(formatted.Contains));
        HandleCommand("workers 5");
        Check("changed setting cancels benchmark immediately", measuring == null && chatGui.last.Contains("取消"));
        foreach (var arg in new[] { "cb clear", "font clear", "cb stash off", "copy stats", "spin iter 123" })
        {
            HandleCommand("bench 5");
            Check("start before " + arg, measuring != null);
            HandleCommand(arg);
            Check(arg + " cancels benchmark", measuring == null);
        }
        HandleCommand("copy off");
        HandleCommand("copy on");
        Check("partial copy availability", CopyMode == 1);
        HandleCommand("spin iter 0");
        Check("zero pauses spinning", spinCfg->Enabled == 0);
        HandleCommand("spin on");
        Check("iteration budget restored", spinCfg->Enabled == 1 && spinCfg->SpinIterations == 123 && spinCfg->SpinTicks == 0);
        wakeCfg->TotalCalls = wakeCfg->SetEventCalls = wakeCfg->ChainWakes = 1200;
        HandleCommand("spin 27");
        Check("wake counters reset together", wakeCfg->TotalCalls == 0 && wakeCfg->SetEventCalls == 0 && wakeCfg->ChainWakes == 0);
        HandleCommand("spin 0");
        HandleCommand("all on");
        Check("time budget restored", spinCfg->Enabled == 1 && spinCfg->SpinTicks == 81000);
        wakeCfg->ChainPending = 3;
        HandleCommand("all off");
        Check("pause clears relay demand", wakeCfg->Enabled == 0 && wakeCfg->ChainPending == 0);
        notifierLock = 0x300;
        InitializeCriticalSection(gameBase + notifierLock);
        try
        {
            notifierHookActive = true;
            HandleCommand("notifier on");
            notifierCfg->Dirty = 0;
            HandleCommand("bench 5");
            HandleCommand("notifier on");
            HandleCommand("notifier scan");
            Check("read-only notifier commands do not rebuild", measuring != null && notifierCfg->Dirty == 0);
            HandleCommand("notifier paired");
            Check("mode change invalidates once", measuring == null && notifierCfg->Dirty == 1 && NotifierMode == 2);
        }
        finally
        {
            notifierHookActive = false;
            DeleteCriticalSection(gameBase + notifierLock);
        }
    }

    private void TestUpdates()
    {
        HandleCommand("status");
        Check("idle has no framework callbacks", framework.Listeners == 0);
        HandleCommand("bench 5");
        HandleCommand("bench 5");
        Check("single warm-up callback", framework.Listeners == 1);
        client.TerritoryType++;
        framework.Tick();
        Check("zone cancellation unsubscribes", framework.Listeners == 0 && measuring == null);
        HandleCommand("lod on");
        HandleCommand("cull on");
        HandleCommand("bench 5");
        Check("LOD and benchmark share callback", framework.Listeners == 1);
        *(int*)crowd = 123;
        framework.Tick();
        Check("LOD clears inactive frame", *(int*)crowd == 0);
        HandleCommand("bench stop");
        HandleCommand("lod off");
        Check("cull keeps callback", framework.Listeners == 1);
        *(int*)crowd = 456;
        HandleCommand("cull off");
        Check("final disable clears published tag", framework.Listeners == 0 && *(int*)crowd == 0);
        HandleCommand("lod on");
        HandleCommand("all off");
        Check("all off unsubscribes", framework.Listeners == 0);
        HandleCommand("bench 5");
        EndWindow();
        var pending = new TaskCompletionSource<string>();
        report = pending.Task;
        framework.Tick();
        Check("pending report keeps callback", framework.Listeners == 1);
        pending.SetResult("done");
        framework.Tick();
        Check("report delivered once", chatGui.last == "done" && framework.Listeners == 0 && report == null);
        HandleCommand("bench 5");
        HandleCommand("bench stop");
        Check("explicit stop unsubscribes", framework.Listeners == 0);
    }

    private void TestLodPair()
    {
        byte[] window = Enumerable.Repeat((byte)0x90, 16).ToArray();
        var finish = new PreparedPatch("Finish", gameBase + 0x100, gameBase + 0x400, window[..5]);
        var sample = new PreparedPatch("Sample", gameBase + 0x200, gameBase + 0x500, window[..5]);
        Marshal.Copy(window, 0, finish.Site, window.Length);
        Marshal.Copy(window, 0, sample.Site, window.Length);
        compat = Compatibility.LodFixture(window);
        InstallLodPair(finish, null);
        Check("unprepared pair writes nothing", !LodActive && patches.Count == 0 &&
            !compat.Allowed("LOD") && NativeMem.VerifyBytes(finish.Site, window));

        compat = Compatibility.LodFixture(window);
        *(byte*)(sample.Site + 9) ^= 1;
        InstallLodPair(finish, sample);
        Check("second window conflict restores first", stubPublished && !LodActive && patches.Count == 0 &&
            !compat.Allowed("LOD") && NativeMem.VerifyBytes(finish.Site, window) && *(byte*)(sample.Site + 9) == 0x91);
        *(byte*)(sample.Site + 9) ^= 1;

        compat = Compatibility.LodFixture(window);
        InstallLodPair(finish, sample);
        Check("both installed but opt-in", LodActive && !far && !behind && patches.Count == 2 &&
            CompatibilityReport().Contains("LOD  PASS"));
        TestUpdates();
        *(byte*)finish.Site ^= 1;
        Check("conflicting rollback retained for retry", !RollbackTo(0) && patches.Count == 1 &&
            patches[0].Name == "Finish" && NativeMem.VerifyBytes(sample.Site, window));
        *(byte*)finish.Site ^= 1;
        Check("retry restores original bytes", RollbackTo(0) && patches.Count == 0 && NativeMem.VerifyBytes(finish.Site, window));
    }
}
