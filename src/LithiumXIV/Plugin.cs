using P = LithiumXIV.ClientPatterns;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Dalamud.Game.Command;
using Dalamud.Plugin;
using Dalamud.Plugin.Services;

namespace LithiumXIV;

public sealed unsafe partial class Plugin : IDalamudPlugin
{
    private const string CommandName = "/fopt";
    private const string Version = "v2.6.6";
    private const string CommandUsage = """
        /fopt 查看状态，/fopt compat 查看兼容性
        /fopt all on/off 开关优化，/fopt bench <2..30|stop> 测量帧时间
        以下命令均以 /fopt 开头
        状态　status | probe | help
        线程　workers <1..16|on|off> | chain on/dual/off | spin <微秒|iter 次数|on|off>
        开关　wait、cas、drain、single、ways、lod、cull、pose 后接 on/off
        姿势　copy on/off/local/bind/stats
        渲染　cb on/off/stats/clear | cb stash on/off | gather on/legacy/off
        资源　notifier on/paired/legacy/off/scan | font on/tail/off/clear
        """;

    private NotifierFilter? notifierFilter;
    private int notifierHead, notifierLock;

    private const int MaxCompactNodes = 65536;
    private const int DefaultSpinMicros = 25;

    // A resident page near the game image: [config structs][stubs + trampolines]
    private const int StubPageSize = 0x4000;
    private const int CfgWakeOff = 0x000, CfgSpinOff = 0x040, CfgNotifierOff = 0x080, CfgFontOff = 0x0E0, CfgCbOff = 0x120;
    private const int CodeStartOff = 0x200;
    private const int CodeEndOff = 0x3000;   // unwind data and the function table live above this

    // Own prolog of the Asm64 notifier stubs: push rsi; push rdi; push r12; push r13; sub rsp,20h
    private static readonly (byte Offset, byte Op, byte Info)[] NotifierUnwind = { (1, 0, 6), (2, 0, 7), (4, 0, 12), (6, 0, 13), (10, 2, 3) };
    private static readonly (byte Offset, byte Op, byte Info)[] NoUnwind = Array.Empty<(byte, byte, byte)>();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void RebuildCallbackDelegate();

    private sealed record PatchRecord(string Name, nint Addr, byte[] Orig, byte[] New);
    private sealed record PreparedPatch(string Name, nint Site, nint Stub, byte[] Expected);

    private readonly ICommandManager commandManager;
    private readonly IChatGui chatGui;
    private readonly IPluginLog log;

    private readonly object gate = new();
    private readonly nint gameBase;
    private readonly int imageSize;
    private readonly RebuildCallbackDelegate rebuildDelegate; // keeps the unmanaged thunk alive

    private readonly List<PatchRecord> patches = new();

    private nint stubPage;
    private nint exchange16;
    private bool stubPublished;
    private bool commandRegistered;
    private int stubCursor;

    private WakeWorkersConfig* wakeCfg;
    private WorkerSpinConfig* spinCfg;
    private NotifierCompactConfig* notifierCfg;
    private FontMapConfig* fontCfg;
    private CbReuseConfig* cbCfg;
    private int* dispatch;
    private int* single;
    private int* pose;
    private bool singleActive, poseActive;
    private UnwindRegistrar? unwind;
    private string unwindState = "未注册";
    private double tscPerMicro;
    private long lastRebuildCount;
    private long lastRebuildStamp;

    private nint activeLoop1Mem;
    private nint activeLoop2Mem;

    private bool wakeHookActive;
    private bool spinHookActive;
    private bool barrierHookActive;
    private bool notifierHookActive;
    private bool pairedNotifier; // changed under g_NotifierLock, default false
    private int NotifierMode => !notifierHookActive || notifierCfg->Enabled == 0 ? 0 : pairedNotifier ? 2 : 1;
    private bool fontHookActive;
    private bool cbHookActive;
    private bool cbCommitActive;
    private nint stashTable;
    private bool disposed;

    public Plugin(
        ICommandManager commandManager,
        IChatGui chatGui,
        IPluginLog log, IFramework framework, IObjectTable objects, IClientState client,
        IPartyList party, ITargetManager targets, ICondition conditions)
    {
        this.commandManager = commandManager;
        this.chatGui = chatGui;
        this.log = log;
        this.framework=framework;this.objects=objects;this.client=client;
        this.party=party;this.targets=targets;this.conditions=conditions;

        this.rebuildDelegate = this.RebuildCompactArrays;
        using var process = Process.GetCurrentProcess();
        using var mainModule = process.MainModule;
        this.gameBase = mainModule?.BaseAddress ?? 0;
        this.imageSize = mainModule?.ModuleMemorySize ?? 0;
        if (!string.Equals(mainModule?.ModuleName, "ffxiv_dx11.exe", StringComparison.OrdinalIgnoreCase) || this.gameBase == 0)
        {
            this.log.Error("[LithiumXIV] Failed to locate ffxiv_dx11.exe image.");
            return;
        }

        this.commandRegistered = this.commandManager.AddHandler(CommandName, new CommandInfo(this.OnCommand)
        {
            HelpMessage = "查看状态，输入 /fopt help 查看命令。",
        });
        if (!this.commandRegistered)
        {
            this.log.Error($"[LithiumXIV] Could not register {CommandName}; plugin inactive.");
            return;
        }

        long start = Stopwatch.GetTimestamp();
        InspectClient(mainModule!.FileName);
        log.Information($"[LithiumXIV] Matched in {Stopwatch.GetElapsedTime(start).TotalMilliseconds:F1} ms.\n{compat.Report()}");
        if (!compat.Any || compat.LayoutResolver is not { } layout) return;
        lock (this.gate)
            this.InstallAllPatches(layout);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Patch helpers
    // ---------------------------------------------------------------------------------------------------------------

    private bool AllocStubPage(string? layout = null, nint holderAddress = 0)
    {
        if (layout != null) TryReuse(layout, holderAddress);
        if (!reused)
            this.stubPage = NativeMem.AllocNear(this.gameBase, this.gameBase + this.imageSize, StubPageSize, NativeMem.PAGE_EXECUTE_READWRITE);
        if (this.stubPage == 0)
        {
            this.log.Error("[LithiumXIV] Could not allocate a code page within +-2GiB of ffxiv_dx11.exe; plugin inactive.");
            return false;
        }

        this.wakeCfg = (WakeWorkersConfig*)(this.stubPage + CfgWakeOff);
        this.spinCfg = (WorkerSpinConfig*)(this.stubPage + CfgSpinOff);
        this.notifierCfg = (NotifierCompactConfig*)(this.stubPage + CfgNotifierOff);
        this.fontCfg = (FontMapConfig*)(this.stubPage + CfgFontOff);
        this.cbCfg = (CbReuseConfig*)(this.stubPage + CfgCbOff);
        this.single = (int*)(this.stubPage + 0x1C0);
        this.pose = (int*)(this.stubPage + 0x1C4);
        waitConfig = (int*)(this.stubPage + 0x1C8);
        dispatch = (int*)(this.stubPage + 0x1D0); // 16 bytes, code starts at 0x200
        this.stubCursor = CodeStartOff;
        this.unwind ??= new UnwindRegistrar(this.stubPage, StubPageSize, CodeEndOff);
        return true;
    }

    private nint PlaceCode(byte[] code)
    {
        this.stubCursor = (this.stubCursor + 15) & ~15;
        if (this.stubCursor + code.Length > CodeEndOff)
            throw new InvalidOperationException("stub page exhausted");
        nint dst = this.stubPage + this.stubCursor;
        if (!reused) NativeMem.CopyToExec(dst, code);
        else if (!NativeMem.VerifyBytes(dst, code))
            throw new InvalidOperationException("resident stub differs");
        this.stubCursor += code.Length;
        return dst;
    }

    /// <summary>Describes a placed stub's frame for stack walks; failures only cost unwindability, never a patch.</summary>
    private void DescribeStub(string name, nint stub, int length, (byte Offset, byte Op, byte Info)[] own, nint parentSite)
    {
        if (this.unwind == null) return;
        string? err = this.unwind.Add(stub, length, own, parentSite);
        if (err != null) this.log.Warning($"[LithiumXIV] No unwind data for '{name}': {err}");
    }

    private nint PlaceStub(string name, byte[] code, (byte Offset, byte Op, byte Info)[] own, nint parentSite)
    {
        nint stub = this.PlaceCode(code);
        this.DescribeStub(name, stub, code.Length, own, parentSite);
        return stub;
    }

    private bool ApplyPatch(string name, nint addr, byte[] newBytes, byte[] expected)
    {
        if (newBytes.Length != expected.Length || !compat.Authorize(name, addr - gameBase, expected, MatchesImage))
        {
            log.Warning($"[LithiumXIV] Preflight rejected {name} at installation.");
            return false;
        }
        var patch = new PatchRecord(name, addr, expected, newBytes);
        this.patches.EnsureCapacity(this.patches.Count + 1);
        if (!NativeMem.TryAtomicPatch(addr, newBytes, expected, out _, name == "Single" ? exchange16 : 0))
        {
            this.log.Warning($"[LithiumXIV] Could not install '{name}' @ +0x{(long)(addr - this.gameBase):X}: bytes changed, unaligned span, or protection error.");
            return false;
        }
        this.stubPublished = true;
        this.patches.Add(patch);
        return true;
    }

    private bool ApplyJmpPatch(string name, nint site, nint dest, byte[] signature)
    {
        var bytes = NativeMem.MakeJmpRel32(site, dest, out bool inRange);
        if (!inRange)
        {
            this.log.Warning($"[LithiumXIV] '{name}': stub out of rel32 range.");
            return false;
        }
        return this.ApplyPatch(name, site, bytes, signature[..bytes.Length]);
    }

    private bool RollbackTo(int mark)
    {
        bool restored = true;
        for (int i = this.patches.Count - 1; i >= mark; i--)
        {
            var p = this.patches[i];
            if (!NativeMem.TryAtomicPatch(p.Addr, p.Orig, p.New, out _, p.Name == "Single" ? exchange16 : 0) &&
                !NativeMem.VerifyBytes(p.Addr, p.Orig))
            {
                restored = false;
                this.log.Warning($"[LithiumXIV] Could not restore '{p.Name}'. Its stub remains mapped; restart the game before reloading the plugin.");
                continue;
            }
            this.patches.RemoveAt(i);
        }
        return restored;
    }

    private bool ApplyPrepared(PreparedPatch p) => ApplyJmpPatch(p.Name, p.Site, p.Stub, p.Expected);

    private void InstallLodPair(PreparedPatch? finish, PreparedPatch? sample)
    {
        if (!compat.Allowed("LOD")) return;
        if (finish == null || sample == null)
        {
            compat.Reject("LOD", $"SKIP {(finish == null ? "Finish" : "Sample")} not prepared");
            return;
        }
        int mark = patches.Count;
        if (ApplyPrepared(finish) && ApplyPrepared(sample))
        {
            finishActive = sampleActive = true;
            return;
        }
        if (RollbackTo(mark)) compat.Reject("LOD", "SKIP paired installation failed");
        else compat.ReportFailedRollback("LOD");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Installation
    // ---------------------------------------------------------------------------------------------------------------

    private void InstallAllPatches(ClientResolver layout)
    {
        if (this.disposed) return;

        try
        {
            string approved = compat.Report();
            nint holder = compat.Allowed("CbStash") && layout.Buffers is { } group ? gameBase + group["Holder"] : 0;
            if (!this.AllocStubPage(approved, holder)) return;
            var clock = compat.Allowed("WorkerSpin") ? BeginCalibration() : default;

            if (compat.Allowed("Workers") && layout.Workers is { } workers)
            {
                InstallWakeWorkersHook(workers);
                if (compat.Allowed("Barrier")) InstallBarrierHook(workers);
                if (wakeHookActive && barrierHookActive && compat.Allowed("WorkerSpin")) InstallWorkerSpinHook(workers);
                if (spinHookActive) wakeCfg->ChainEnabled = 1;
            }
            if (compat.Allowed("Notifier") && layout.Notifier is { } notifier) InstallNotifierCompactHooks(notifier);
            if (compat.Allowed("FontMap") && layout.Font is { } font) InstallFontMapHook(font);
            if (compat.Allowed("CbReuse") && layout.Buffers is { } buffers) InstallCbReuseHook(buffers);

            var extra = new List<PreparedPatch>();
            PreparedPatch? finish = null, sample = null;
            void Prepare(Pattern pattern, Block block, int offset, byte[] code)
            {
                string name = pattern.Name;
                if (!NativeMem.VerifyBytes(gameBase + block.Rva, block.Bytes))
                {
                    log.Warning($"[LithiumXIV] {name} changed during installation, skipped.");
                    return;
                }
                nint site = gameBase + block.Rva + offset;
                nint stub = this.PlaceCode(code);
                // The pose frame saves XMM6 only after the entry check. Use the matching parent
                // unwind ranges on each side of that instruction.
                int split = name == "Pose" ? GeneratedStubs.Pose_Split : code.Length;
                var reason = this.unwind!.Add(stub, split, NoUnwind, name is "Finish" or "LocalCopy" or "BindCopy" ? 0 : site);
                if (reason == null && split < code.Length)
                    reason = this.unwind.Add(stub + split, code.Length - split, NoUnwind, gameBase + block.Rva + 0x30);
                if (reason != null) { this.log.Warning($"{name} skipped: {reason}"); return; }
                var prepared = new PreparedPatch(name, site, stub, block.Bytes[offset..(offset + 5)]);
                if (name == "Finish") finish = prepared;
                else if (name == "Sample") sample = prepared;
                else extra.Add(prepared);
            }
            ulong Address(Block block) => (ulong)(gameBase + block.Rva);
            if (compat.Allowed("Single") && layout.Single is { } job)
            {
                exchange16 = PlaceCode(GeneratedStubs.Exchange16);
                string? reason = unwind!.Add(exchange16, GeneratedStubs.Exchange16.Length, GeneratedStubs.Exchange16_Unwind, 0);
                if (reason == null)
                    Prepare(P.Single, job[P.Single], Compatibility.SingleOffset, StubBuilders.Single((ulong)single, Address(job[P.Single])));
                else compat.Reject("Single", $"SKIP atomic helper: {reason}");
            }
            if (compat.Allowed("Pose") && layout.Pose is { } bones)
                Prepare(P.Pose, bones[P.Pose], 0x20, StubBuilders.Pose((ulong)pose, Address(bones[P.Pose])));

            if (crowd == null)
                crowd = (byte*)NativeMem.VirtualAlloc(0, ArenaBytes, NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
            if (crowd != null)
            {
                if (compat.Allowed("LocalCopy") && layout.LocalCopy is { } local)
                    Prepare(P.LocalCopy, local[P.LocalCopy], 0x19, StubBuilders.LocalCopy((ulong)CopyConfig, Address(local[P.LocalCopy])));
                if (compat.Allowed("BindCopy") && layout.BindCopy is { } bind)
                    Prepare(P.BindCopy, bind[P.BindCopy], 0x18, StubBuilders.BindCopy((ulong)CopyConfig, Address(bind[P.BindCopy])));
                if (compat.Allowed("LOD") && layout.Animation is { } animation)
                {
                    Prepare(P.Finish, animation[P.Finish], 0, StubBuilders.Finish((ulong)crowd, Address(animation[P.Finish])));
                    Prepare(P.Sample, animation[P.Sample], 0xB1, StubBuilders.Sample((ulong)crowd,
                        Address(animation[P.Sample]), Address(animation[P.Clock])));
                }
                if (compat.Allowed("Gather") && layout.Gather is { } sort)
                    Prepare(P.Gather, sort[P.Gather], Compatibility.GatherOffset, StubBuilders.Gather((ulong)crowd, Address(sort[P.Gather])));
            }
            string? err = this.unwind!.Register();
            if (err == null)
            {
                foreach (var item in extra)
                {
                    if (!ApplyPrepared(item)) continue;
                    if (item.Name == "Single") singleActive = true;
                    else if (item.Name == "Gather") gatherActive = true;
                    else if (item.Name == "LocalCopy") copyAvailable |= 1;
                    else if (item.Name == "BindCopy") copyAvailable |= 2;
                    else if (item.Name == "Pose") poseActive = true;
                }
                InstallLodPair(finish, sample);
            }
            // The worker hook is still disabled. Publish its time budget before enabling it.
            if (spinHookActive)
            {
                tscPerMicro = CalibrateTsc(clock);
                spinCfg->SpinTicks = (ulong)(DefaultSpinMicros * tscPerMicro);
            }
            SetAllEnabled(true);
            if (err == null && approved == compat.Report() && Compatibility.Modules.All(m => !compat.Allowed(m) || Installed(m)))
                RememberLayout(approved);
            this.unwindState = err ?? $"{this.unwind.Count} 段";
            if (err != null) this.log.Warning($"[LithiumXIV] Unwind table not registered: {err}");

            this.log.Information(
                $"[LithiumXIV {Version}] Installed: CopyReady={copyAvailable}, LodReady={LodActive}, GatherReady={gatherActive}, Single={this.singleActive}, Pose={this.poseActive}, Workers={this.wakeHookActive}, WorkerSpin={this.spinHookActive} (TSC {this.tscPerMicro:F1}/us), Barrier={this.barrierHookActive}, NotifierCompact={this.notifierHookActive}, FontMap={this.fontHookActive}, CbReuse={this.cbHookActive}, CbStash={this.cbCommitActive}, Unwind={this.unwindState}, ReusedNative={reused}");
        }
        catch (Exception ex)
        {
            this.log.Error(ex, $"[LithiumXIV {Version}] Exception during InstallAllPatches; rolling back.");
            this.UninstallPatches();
        }
    }

    private void InstallWakeWorkersHook(ClientGroup g)
    {
        var signature = g[P.Wake].Bytes;
        nint target = gameBase + g[P.Wake].Rva;
        if (!NativeMem.VerifyBytes(target, signature))
        {
            this.log.Warning("[LithiumXIV] WakeWorkers sig mismatch; skipped.");
            return;
        }

        nint tramp = this.PlaceCode(NativeMem.BuildTrampolineBytes(target, signature.AsSpan(0, 5)));

        // Keep the original wake path until the relay consumer is installed.
        this.wakeCfg->Enabled = 0;
        this.wakeCfg->MaxActiveWorkers = 6; // 6 active physical workers paired with spin-wait
        this.wakeCfg->SetEventIatAddr = (ulong)(gameBase + g["SetEvent"]);
        this.wakeCfg->OrigTrampoline = (ulong)tramp;
        this.wakeCfg->ChainEnabled = 0;

        nint stub = this.PlaceStub("WakeWorkers", StubBuilders.BuildWakeWorkersStub((ulong)this.wakeCfg, (ulong)this.spinCfg, (ulong)dispatch), GeneratedStubs.Wake_Unwind, 0);
        this.wakeHookActive = this.ApplyJmpPatch("WakeWorkers", target, stub, signature);
    }

    private void InstallWorkerSpinHook(ClientGroup g)
    {
        var signature = g[P.Worker].Bytes;
        nint target = gameBase + g[P.Worker].Rva;
        if (!NativeMem.VerifyBytes(target, signature))
        {
            this.log.Warning("[LithiumXIV] WorkerSleep sig mismatch; skipped.");
            return;
        }

        this.spinCfg->Enabled = 0;
        this.spinCfg->SpinIterations = 4000; // fallback when the TSC could not be calibrated
        this.spinCfg->QueueHeadAddr = (ulong)(gameBase + g["QueueHead"]);
        this.spinCfg->QueueTailAddr = (ulong)(gameBase + g["QueueTail"]);
        this.spinCfg->WaitForSingleIat = (ulong)(gameBase + g["WaitForSingleObject"]);

        byte[] code = StubBuilders.BuildWorkerSpinStub((ulong)this.spinCfg, (ulong)this.wakeCfg, (ulong)(target + 30), (ulong)dispatch);
        nint stub = this.PlaceCode(code);
        // Spin and sleep run in the worker loop's frame; only the relay section pushes a frame of its own.
        const int split = GeneratedStubs.WorkerSleep_Split;
        this.DescribeStub("WorkerSpin", stub, split, NoUnwind, target);
        this.DescribeStub("WorkerSpinRelay", stub + split, code.Length - split, StubBuilders.ShiftUnwind(GeneratedStubs.WorkerSleep_Unwind, split), target);
        this.spinHookActive = this.ApplyJmpPatch("WorkerSpin", target, stub, signature);
    }

    private void InstallBarrierHook(ClientGroup g)
    {
        if (!this.wakeHookActive) return;

        var barrier = g[P.Barrier];
        if (!NativeMem.VerifyBytes(gameBase + barrier.Rva, barrier.Bytes)) return;
        nint callSite = gameBase + barrier.Rva + 0x28;
        nint stub = this.PlaceCode(StubBuilders.BuildBarrierSleepStub((ulong)this.spinCfg, (ulong)(gameBase + g["SleepZero"]), (ulong)waitConfig));

        long rel = (long)stub - ((long)callSite + 5);
        if (rel < int.MinValue || rel > int.MaxValue) return;
        var newRel = BitConverter.GetBytes((int)rel);
        this.barrierHookActive = this.ApplyPatch("IdleBarrierSleep0", callSite + 1, newRel, barrier.Bytes[0x29..0x2D]);
    }

    private void InstallNotifierCompactHooks(ClientGroup g)
    {
        nint loop1 = gameBase + g[P.Loop1].Rva;
        nint loop2 = gameBase + g[P.Loop2].Rva;
        nint insert = gameBase + g[P.Insert].Rva + 0x50;
        nint remove = gameBase + g[P.Remove].Rva + 0x62;
        notifierHead = g["Head"];
        notifierLock = g["Lock"];
        uint noop = (uint)g["Noop"], b1 = (uint)g["Buffer1"], b2 = (uint)g["Buffer2"];
        uint b3 = (uint)g["Buffer3"], tex = (uint)g["Texture"];
        notifierFilter = new(noop + 0x10, noop + 0x20, b1, b1 + 0x90, b2, b2 + 0x90,
            b3, b3 + 0x90, tex, tex + 0x110);

        this.activeLoop1Mem = NativeMem.VirtualAlloc(0, (nuint)(MaxCompactNodes * sizeof(nint)), NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        this.activeLoop2Mem = NativeMem.VirtualAlloc(0, (nuint)(MaxCompactNodes * sizeof(nint)), NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        if (this.activeLoop1Mem == 0 || this.activeLoop2Mem == 0)
        {
            this.ReleaseNotifierArrays();
            this.log.Warning("[LithiumXIV] Could not allocate notifier arrays; skipped.");
            return;
        }

        nint lockAddr = gameBase + notifierLock;
        this.notifierCfg->HeadPtrAddr = (ulong)(gameBase + notifierHead);
        this.notifierCfg->RebuildCallbackPtr = (ulong)Marshal.GetFunctionPointerForDelegate(this.rebuildDelegate);
        this.notifierCfg->ActiveLoop1Ptr = (ulong)this.activeLoop1Mem;
        this.notifierCfg->ActiveLoop2Ptr = (ulong)this.activeLoop2Mem;

        nint stub1 = this.PlaceStub("NotifierLoop1", StubBuilders.BuildNotifierCompactStub((ulong)this.notifierCfg, true, (ulong)(loop1 + 30)), NotifierUnwind, loop1);
        nint stub2 = this.PlaceStub("NotifierLoop2", StubBuilders.BuildNotifierCompactStub((ulong)this.notifierCfg, false, (ulong)(loop2 + 32)), NotifierUnwind, loop2);
        // The insert exit replaces a tail jump (frame already popped): a leaf, which needs no entry.
        nint insertStub = this.PlaceCode(StubBuilders.BuildNotifierInsertExitStub((ulong)this.notifierCfg, (ulong)(gameBase + g["LeaveCriticalSection"])));
        nint removeStub = this.PlaceStub("NotifierRemoveExit", StubBuilders.BuildNotifierRemoveExitStub((ulong)this.notifierCfg, (ulong)lockAddr, (ulong)(remove + 7)), NoUnwind, remove);

        NativeMem.EnterCriticalSection(lockAddr);
        try
        {
            int mark = this.patches.Count;
            if (!this.ApplyJmpPatch("NotifierInsertExit", insert, insertStub, g[P.Insert].Bytes[0x50..]) ||
                !this.ApplyJmpPatch("NotifierRemoveExit", remove, removeStub, g[P.Remove].Bytes[0x62..]) ||
                !this.ApplyJmpPatch("NotifierLoop1", loop1, stub1, g[P.Loop1].Bytes) ||
                !this.ApplyJmpPatch("NotifierLoop2", loop2, stub2, g[P.Loop2].Bytes))
            {
                if (!this.RollbackTo(mark)) compat.ReportFailedRollback("Notifier");
                this.ReleaseNotifierArrays();
                return;
            }

            this.notifierCfg->Dirty = 1;
            this.notifierCfg->Enabled = 1;
            this.notifierHookActive = true;
        }
        finally
        {
            NativeMem.LeaveCriticalSection(lockAddr);
        }
    }

    /// <summary>
    /// Invoked from Loop1/Loop2 while g_NotifierLock is ALREADY held, ONLY when Dirty != 0.
    /// Separates active dynamic resources from static read-only / no-op resources into contiguous L1-friendly arrays.
    /// </summary>
    private void RebuildCompactArrays()
    {
        if (this.notifierCfg == null || this.activeLoop1Mem == 0 || this.activeLoop2Mem == 0) return;

        var timing = Volatile.Read(ref notifierTiming);
        long start = timing == null ? 0 : Stopwatch.GetTimestamp();
        byte* head = *(byte**)(gameBase + notifierHead);
        ulong* first = (ulong*)this.activeLoop1Mem;
        ulong* second = (ulong*)this.activeLoop2Mem;
        var counts = pairedNotifier
            ? notifierFilter!.Paired((ulong)this.gameBase, head, first, second, MaxCompactNodes)
            : notifierFilter!.Legacy((ulong)this.gameBase, head, first, second, MaxCompactNodes);
        this.notifierCfg->TotalListCount = counts.Total;
        this.notifierCfg->ActiveLoop1Count = counts.First;
        this.notifierCfg->ActiveLoop2Count = counts.Second;
        this.notifierCfg->Dirty = 0;
        if (timing != null) timing.Record(Stopwatch.GetTimestamp() - start, counts.Total);
    }

    private void InstallFontMapHook(ClientGroup g)
    {
        nint target = gameBase + g[P.Font].Rva;
        var signature = g[P.Font].Bytes;
        if (!NativeMem.VerifyBytes(target, signature)) return;

        nint tramp = this.PlaceCode(NativeMem.BuildTrampolineBytes(target, signature.AsSpan(0, 5)));

        this.fontCfg->Enabled = FontMapConfig.FullBucket;
        this.fontCfg->HashPrefixTable = (ulong)this.PlaceCode(StubBuilders.BuildFontHashPrefixTable());
        this.fontCfg->OrigTrampoline = (ulong)tramp;

        nint stub = this.PlaceCode(StubBuilders.BuildFontMapStub((ulong)this.fontCfg));
        this.fontHookActive = this.ApplyJmpPatch("FontMap", target, stub, signature);
    }

    private void InstallCbReuseHook(ClientGroup g)
    {
        var fn = g[P.Acquire];
        if (!NativeMem.VerifyBytes(gameBase + fn.Rva, fn.Bytes)) return;

        this.cbCfg->Enabled = 1;
        this.cbCfg->Stats = 0;
        this.cbCfg->AllocHolderAddr = (ulong)(gameBase + g["Holder"]);
        this.cbCfg->ExpectedVtable = (ulong)(gameBase + g["Small"]);
        this.cbCfg->WrapperVtable = (ulong)(gameBase + g["Wrapper"]);
        this.cbCfg->WrapperInner = 0x90;

        nint site = gameBase + fn.Rva + 0x5A;
        nint stub = this.PlaceStub("CbReuse",
            StubBuilders.BuildCbReuseStub((ulong)this.cbCfg, (ulong)(site + 0x48), (ulong)(site + 7)),
            GeneratedStubs.CbReuse_Unwind, site);
        this.cbHookActive = this.ApplyJmpPatch("CbReuse", site, stub, fn.Bytes[0x5A..]);
        if (this.cbHookActive && compat.Allowed("CbStash")) this.InstallCbCommitHook(g);
    }

    /// <summary>
    /// The submit thread frees every uploaded staging block in 0x232080, so Map usually finds none to reuse. Park
    /// them in a stash keyed by buffer instead. Blocks stay owned by the game's allocator and are freed when displaced;
    /// at most StashSlots blocks are held, and they stay held if the plugin unloads.
    /// </summary>
    private void InstallCbCommitHook(ClientGroup g)
    {
        var fn = g[P.Commit];
        if (!NativeMem.VerifyBytes(gameBase + fn.Rva, fn.Bytes)) return;

        if (this.stashTable == 0)
            this.stashTable = NativeMem.VirtualAlloc(0, StashBytes, NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        if (this.stashTable == 0) return;
        this.cbCfg->StashTable = (ulong)this.stashTable;
        this.cbCfg->StashEnabled = 1;

        nint site = gameBase + fn.Rva + 0x70;
        nint stub = this.PlaceStub("CbCommit",
            StubBuilders.BuildCbCommitStub((ulong)this.cbCfg, (ulong)(site + 12),
                (ulong)(site + 0x40), (ulong)(site + 7)),
            GeneratedStubs.CbCommit_Unwind, site);
        this.cbCommitActive = this.ApplyJmpPatch("CbCommit", site, stub, fn.Bytes[0x70..]);
        if (!this.cbCommitActive) this.cbCfg->StashEnabled = 0; // an in-flight acquire can already see this table
    }

    private readonly record struct ClockSample(nint Reader, long Before, ulong Cycles, long After);

    private static ClockSample ReadClock(nint reader)
    {
        long before = Stopwatch.GetTimestamp();
        ulong cycles = ((delegate* unmanaged<ulong>)reader)();
        return new(reader, before, cycles, Stopwatch.GetTimestamp());
    }

    private ClockSample BeginCalibration()
    {
        try
        {
            nint fn = PlaceCode([0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0xC3]); // rdtsc; shl rdx,32; or rax,rdx; ret
            _ = ReadClock(fn); // Warm the unmanaged call before measuring its uncertainty.
            return ReadClock(fn);
        }
        catch (Exception ex)
        {
            log.Warning(ex, "[LithiumXIV] TSC reader unavailable; using pause iterations.");
            return default;
        }
    }

    private static double ClockRate(ClockSample start, ClockSample end, bool duringInstall = true)
    {
        long interval = end.Before - start.After;
        long uncertainty = start.After - start.Before + (end.After - end.Before);
        if (interval <= 0 || (duringInstall && interval < Stopwatch.Frequency * 3 / 1000) ||
            end.Cycles <= start.Cycles ||
            uncertainty < 0 || uncertainty * 200 > interval) return 0;
        double us = (interval + uncertainty * 0.5) * 1e6 / Stopwatch.Frequency;
        double rate = (end.Cycles - start.Cycles) / us;
        return rate is > 100 and < 10000 ? rate : 0;
    }

    private double CalibrateTsc(ClockSample start)
    {
        if (start.Reader == 0) return 0;
        // Use time already spent installing patches. If installation was too
        // short or either read was preempted, take fresh isolated samples.
        double rate = ClockRate(start, ReadClock(start.Reader));
        if (rate > 0)
        {
            log.Information("[LithiumXIV] TSC measured during patch installation.");
            return rate;
        }
        try
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                start = ReadClock(start.Reader);
                Thread.Sleep(3);
                rate = ClockRate(start, ReadClock(start.Reader), duringInstall: false);
                if (rate > 0) return rate;
            }
        }
        catch (ThreadInterruptedException ex)
        {
            log.Warning(ex, "[LithiumXIV] TSC calibration interrupted; using pause iterations.");
        }
        return 0;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Commands
    // ---------------------------------------------------------------------------------------------------------------

    private void OnCommand(string command, string args)
    {
        lock (this.gate)
            this.HandleCommand(args);
    }

    private bool updateSubscribed;

    // Only commands and frame updates can start or end work. Both hold gate.
    // Keep polling a pending report until the framework thread can deliver it.
    private void RefreshUpdates()
    {
        bool needed = !disposed && ((LodActive && (far || behind)) || measuring != null || report != null);
        if (needed == updateSubscribed) return;
        if (needed) framework.Update += OnUpdate;
        else framework.Update -= OnUpdate;
        updateSubscribed = needed;
    }

    private void OnUpdate(IFramework _)
    {
        lock (gate)
        {
            if (disposed) return;
            try
            {
                if (far || behind) UpdateLod();
                if (measuring != null || report != null) UpdateBenchmark();
            }
            finally { RefreshUpdates(); }
        }
    }

    private void HandleCommand(string args)
    {
        if (disposed) return;
        try { RunCommand(args); }
        finally { RefreshUpdates(); }
    }

    private void RunCommand(string args)
    {
        var parts = args.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        string sub = parts.Length == 0 ? "status" : parts[0].ToLowerInvariant();
        if (sub == "help")
        {
            this.chatGui.Print(CommandUsage);
            return;
        }
        if (sub == "compat")
        {
            this.chatGui.Print(CompatibilityReport());
            return;
        }
        if (this.stubPage == 0)
        {
            this.chatGui.PrintError($"[LithiumXIV {Version}] 未安装，请用 /fopt compat 查看检查结果。");
            return;
        }

        if (sub == "status")
        {
            this.PrintStatus();
            return;
        }

        string val = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";

        switch (sub)
        {
            case "ways":
                if (!cbCommitActive || !cbHookActive) { chatGui.PrintError("缓冲暂存未激活"); return; }
                if (val is not ("on" or "off")) { chatGui.Print("/fopt ways on|off"); return; }
                SetFourWay(val == "on");
                log.Information($"[FoptWays] placement={cbCfg->FourWay} lookup={cbCfg->SearchPeers}");
                break;
            case "cas":
            case "drain":
                if (!wakeHookActive || !spinHookActive) { chatGui.PrintError("唤醒模块未激活"); return; }
                if (val is not ("on" or "off")) { chatGui.Print($"/fopt {sub} on|off"); return; }
                Volatile.Write(ref dispatch[sub == "cas" ? 0 : 1], val == "on" ? 1 : 0);
                log.Information($"[FoptDispatch] cas={dispatch[0]} drain={dispatch[1]}");
                break;
            case "bench":
                StartBenchmark(val);
                break;
            case "wait":
                if (!barrierHookActive || !spinHookActive) { chatGui.PrintError("等待优化未激活"); return; }
                if (val is not ("on" or "off")) { chatGui.Print("/fopt wait on|off"); return; }
                Volatile.Write(ref *waitConfig, val == "on" ? 1 : 0);
                chatGui.Print($"[Fopt] wait={val}");
                break;
            case "copy":
            {
                if (crowd == null || copyAvailable == 0) { chatGui.PrintError("姿势复制未激活"); return; }
                if (val == "stats") Volatile.Write(ref *(int*)(CopyConfig+4), CopyStats ^ 1);
                else
                {
                    int requested = val switch { "off"=>0, "local"=>1, "bind"=>2, "on"=>copyAvailable, _=>-1 };
                    if (requested < 0) { chatGui.Print("/fopt copy on|off|local|bind|stats"); return; }
                    if ((requested & copyAvailable) != requested) { chatGui.PrintError("该复制路径未激活"); return; }
                    Volatile.Write(ref *(int*)CopyConfig, requested);
                }
                log.Information($"[FoptCopy] copy={CopyMode} copyStats={CopyStats}");
                break;
            }
            case "probe":
                log.Information($"[FoptProbe] {CrowdStatus().Replace('\n',' ')} notifier={NotifierMode} active1={notifierCfg->ActiveLoop1Count} active2={notifierCfg->ActiveLoop2Count} total={notifierCfg->TotalListCount} chainMode={wakeCfg->ChainEnabled}");
                break;
            case "lod":
            case "cull":
            case "gather":
                if(crowd==null || !(sub=="gather"?gatherActive:LodActive)){this.chatGui.PrintError($"{sub} 未激活");return;}
                if(sub=="gather")
                {
                    int mode=val switch { "off"=>0, "legacy"=>1, "on"=>2, _=>-1 };
                    if(mode<0){this.chatGui.Print("/fopt gather on|legacy|off");return;}
                    Volatile.Write(ref *(int*)(crowd+4),mode);
                }
                else if(val is not ("on" or "off")){this.chatGui.Print($"/fopt {sub} on|off");return;}
                else if(sub=="lod")far=val=="on";
                else behind=val=="on";
                if (sub != "gather" && val == "on")
                    chatGui.Print("[LithiumXIV] 实验性姿势降频可能导致远处人物抽动或隔帧消失。");
                if(!far&&!behind)ResetLod();
                this.PrintStatus();
                break;
            case "pose":
            case "single":
                bool isPose = sub == "pose";
                if (!(isPose ? this.poseActive : this.singleActive)) { this.chatGui.PrintError($"{sub} 未激活"); return; }
                if (val is not ("on" or "off")) { this.chatGui.Print($"/fopt {sub} on|off"); return; }
                Volatile.Write(ref *(isPose ? this.pose : this.single), val == "on" ? 1 : 0);
                this.PrintStatus();
                break;
            case "all":
                if (val is not ("on" or "1" or "off" or "0")) { this.chatGui.Print("用法: /fopt all <on | off>"); return; }
                bool enableAll = val is "on" or "1";
                SetAllEnabled(enableAll);
                this.chatGui.Print($"[LithiumXIV {Version}] 已{(enableAll ? "开启已安装的优化（姿势降频保持原设置）" : "全部暂停")}。");
                this.PrintStatus();
                break;

            case "workers":
                if (!this.wakeHookActive) { this.chatGui.PrintError("Workers Hook 未激活。"); return; }
                int previousWorkers = wakeCfg->Enabled == 0 ? 0 : wakeCfg->MaxActiveWorkers;
                if (val == "on") this.wakeCfg->Enabled = 1;
                else if (val == "off") this.wakeCfg->Enabled = 0;
                else if (int.TryParse(val, out int n) && n >= 1 && n <= 16) { this.wakeCfg->MaxActiveWorkers = n; this.wakeCfg->Enabled = 1; }
                else { this.chatGui.Print("用法: /fopt workers <1..16 | on | off>"); return; }
                if (previousWorkers != (wakeCfg->Enabled == 0 ? 0 : wakeCfg->MaxActiveWorkers))
                {
                    Interlocked.Exchange(ref wakeCfg->ChainPending, 0);
                    ResetWakeStatistics();
                }
                this.PrintStatus();
                break;

            case "chain":
                if (!this.wakeHookActive) { this.chatGui.PrintError("Workers Hook 未激活。"); return; }
                if (!this.spinHookActive && (val is "on" or "dual")) { this.chatGui.PrintError("唤醒接力依赖 WorkerSpin Hook，未激活。"); return; }
                int previousChain = wakeCfg->ChainEnabled;
                if (val == "on") this.wakeCfg->ChainEnabled = 1;
                else if (val == "dual") this.wakeCfg->ChainEnabled = 2;
                else if (val == "off") this.wakeCfg->ChainEnabled = 0;
                else { this.chatGui.Print("用法: /fopt chain <on | dual | off>"); return; }
                if (previousChain != wakeCfg->ChainEnabled)
                {
                    Interlocked.Exchange(ref wakeCfg->ChainPending, 0);
                    ResetWakeStatistics();
                }
                this.PrintStatus();
                break;

            case "spin":
                if (!this.spinHookActive) { this.chatGui.PrintError("WorkerSpin Hook 未激活。"); return; }
                string val2 = parts.Length > 2 ? parts[2] : "";
                var previousSpin = (spinCfg->Enabled, spinCfg->SpinTicks, spinCfg->SpinIterations);
                if (val == "on") this.spinCfg->Enabled = 1;
                else if (val == "off") this.spinCfg->Enabled = 0;
                else if (val == "iter" && int.TryParse(val2, out int it) && it >= 0 && it <= 50000)
                {
                    // Zero pauses spinning without discarding the previous budget.
                    if (it > 0)
                    {
                        this.spinCfg->SpinIterations = it;
                        this.spinCfg->SpinTicks = 0;
                    }
                    this.spinCfg->Enabled = it > 0 ? 1 : 0;
                }
                else if (int.TryParse(val, out int us) && us >= 0 && us <= 2000)
                {
                    if (us > 0 && this.tscPerMicro <= 0) { this.chatGui.PrintError("TSC 未校准，只能用 /fopt spin iter <次数>。"); return; }
                    if (us > 0) this.spinCfg->SpinTicks = (ulong)Math.Max(1, us * this.tscPerMicro);
                    this.spinCfg->Enabled = us > 0 ? 1 : 0;
                }
                else { this.chatGui.Print("用法: /fopt spin <0..2000 微秒 | iter <次数> | on | off> (默认 25 微秒)"); return; }
                if (previousSpin != (spinCfg->Enabled, spinCfg->SpinTicks, spinCfg->SpinIterations))
                {
                    Interlocked.Exchange(ref spinCfg->SpinSaves, 0);
                    Interlocked.Exchange(ref spinCfg->KernelSleeps, 0);
                    ResetWakeStatistics();
                }
                this.PrintStatus();
                break;

            case "notifier":
                if (!this.notifierHookActive) { this.chatGui.PrintError("Notifier Hook 未激活。"); return; }
                if (val is "on" or "legacy" or "paired") { this.SetNotifierEnabled(1, val == "paired"); this.PrintStatus(); }
                else if (val == "off") { this.SetNotifierEnabled(0); this.PrintStatus(); }
                else if (val == "scan") { this.ScanNotifierBreakdown(); }
                else this.chatGui.Print("用法: /fopt notifier <on | paired | legacy | off | scan>");
                break;

            case "cb":
                if (!this.cbHookActive) { this.chatGui.PrintError("CbReuse Hook 未激活。"); return; }
                string cbArg = parts.Length > 2 ? parts[2].ToLowerInvariant() : "";
                var previousCb = (cbCfg->Enabled, cbCfg->Stats, cbCfg->StashEnabled);
                if (val == "on") this.cbCfg->Enabled = 1;
                else if (val == "off") this.cbCfg->Enabled = 0;
                else if (val == "stats") this.cbCfg->Stats = this.cbCfg->Stats == 0 ? 1 : 0;
                else if (val == "stash" && this.cbCommitActive && cbArg is "on" or "off") this.cbCfg->StashEnabled = cbArg == "on" ? 1 : 0;
                else if (val != "clear") { this.chatGui.Print("用法: /fopt cb <on | off | stats(切换统计) | stash on|off | clear>"); return; }
                if (val == "clear") CancelMeasurement("绘制缓冲统计已重置");
                else if (previousCb == (cbCfg->Enabled, cbCfg->Stats, cbCfg->StashEnabled)) { PrintStatus(); break; }
                this.cbCfg->SmallHits = this.cbCfg->LargeHits = this.cbCfg->Misses = this.cbCfg->NoOld = 0;
                this.cbCfg->StashPuts = this.cbCfg->StashTakes = this.cbCfg->StashEvicts = this.cbCfg->VtableMisses = 0;
                this.PrintStatus();
                break;

            case "font":
                if (!this.fontHookActive) { this.chatGui.PrintError("FontMap Hook 未激活。"); return; }
                if (val == "on") { this.fontCfg->Enabled = FontMapConfig.FullBucket; this.PrintStatus(); }
                else if (val == "tail") { this.fontCfg->Enabled = FontMapConfig.TailOnly; this.PrintStatus(); }
                else if (val == "off") { this.fontCfg->Enabled = FontMapConfig.Disabled; this.PrintStatus(); }
                else if (val == "clear")
                {
                    CancelMeasurement("字体统计已重置");
                    this.fontCfg->Hits = 0;
                    this.fontCfg->Misses = 0;
                    this.fontCfg->ChainHits = 0;
                    this.fontCfg->WideFallbacks = 0;
                    this.fontCfg->WideLookups = 0;
                    this.chatGui.Print($"[LithiumXIV {Version}] 已重置字体查找统计。");
                }
                else this.chatGui.Print("用法 /fopt font <on | tail | off | clear>");
                break;

            default:
                this.chatGui.Print("未知命令，输入 /fopt help 查看命令。");
                break;
        }
        // Invalid and read-only commands leave the window intact, even during warm-up.
        if (measuring != null && measuring.Settings != ReadSettings())
            CancelMeasurement("优化设置发生变化");
    }

    private void ResetWakeStatistics()
    {
        Interlocked.Exchange(ref wakeCfg->TotalCalls, 0);
        Interlocked.Exchange(ref wakeCfg->SetEventCalls, 0);
        Interlocked.Exchange(ref wakeCfg->ChainWakes, 0);
    }

    // Startup and /fopt all share the same capability checks. Keep statistics
    // and alternate algorithms independent from this switch.
    private void SetAllEnabled(bool enabled)
    {
        int on = enabled ? 1 : 0;
        if (barrierHookActive && spinHookActive) Volatile.Write(ref *waitConfig, on);
        if (wakeHookActive && spinHookActive)
        {
            Volatile.Write(ref dispatch[0], on);
            Volatile.Write(ref dispatch[1], on);
        }
        if (crowd != null)
        {
            Volatile.Write(ref *(int*)CopyConfig, on * copyAvailable);
            // Pose LOD stays opt-in: skipping FinishAnimation also skips the per-frame reset of the render pose,
            // so in-place post-processing piles up on deferred frames (twitching, vanishing far characters).
            if (!enabled) far = behind = false;
            if (gatherActive) Volatile.Write(ref *(int*)(crowd + 4), on * 2);
            if (!enabled) ResetLod();
        }
        if (this.singleActive) Volatile.Write(ref *this.single,on);
        if (this.poseActive) Volatile.Write(ref *this.pose,on);
        if (this.wakeHookActive) this.wakeCfg->Enabled = on;
        if (!enabled) Interlocked.Exchange(ref wakeCfg->ChainPending, 0);
        if (this.spinHookActive) this.spinCfg->Enabled = on;
        if (this.notifierHookActive) this.SetNotifierEnabled(on);
        if (this.fontHookActive) this.fontCfg->Enabled = on == 1 ? FontMapConfig.FullBucket : FontMapConfig.Disabled;
        if (this.cbHookActive) this.cbCfg->Enabled = on;
        if (cbCommitActive) SetFourWay(on != 0);
    }

    private void SetFourWay(bool enable)
    {
        // Publish support for reads before permitting new secondary writes.
        if (enable) Volatile.Write(ref cbCfg->SearchPeers, 1);
        Volatile.Write(ref cbCfg->FourWay, enable ? 1 : 0);
    }

    private void PrintStatus()
    {
        double avgWake = this.wakeCfg->TotalCalls > 0 ? (double)this.wakeCfg->SetEventCalls / this.wakeCfg->TotalCalls : 0;
        double avgChain = this.wakeCfg->TotalCalls > 0 ? (double)this.wakeCfg->ChainWakes / this.wakeCfg->TotalCalls : 0;
        long spinTot = this.spinCfg->SpinSaves + this.spinCfg->KernelSleeps;
        double spinRate = spinTot > 0 ? 100.0 * this.spinCfg->SpinSaves / spinTot : 0;
        string spinMode = this.spinCfg->SpinTicks != 0 && this.tscPerMicro > 0
            ? $"{this.spinCfg->SpinTicks / this.tscPerMicro:F0}us"
            : $"iters={this.spinCfg->SpinIterations}";
        long fontHits = this.fontCfg->Hits;
        long fontMisses = this.fontCfg->Misses;
        long fontTot = fontHits + fontMisses;
        double fontRate = fontTot > 0 ? 100.0 * fontHits / fontTot : 0;
        long wideLookups = this.fontCfg->WideLookups;
        long wideHits = Math.Max(0, wideLookups - this.fontCfg->WideFallbacks);
        string fontMode = this.fontCfg->Enabled switch
        {
            FontMapConfig.FullBucket => "查整桶",
            FontMapConfig.TailOnly => "只查桶尾",
            _ => "暂停",
        };

        long rebuilds = this.notifierCfg->RebuildCount;
        long now = Stopwatch.GetTimestamp();
        string rebuildRate = "";
        if (this.lastRebuildStamp != 0 && now > this.lastRebuildStamp)
            rebuildRate = $", {(rebuilds - this.lastRebuildCount) * (double)Stopwatch.Frequency / (now - this.lastRebuildStamp):F1}次/秒";
        this.lastRebuildCount = rebuilds;
        this.lastRebuildStamp = now;

        long cbSmall = this.cbCfg->SmallHits, cbLarge = this.cbCfg->LargeHits, cbMiss = this.cbCfg->Misses, cbNoOld = this.cbCfg->NoOld;
        long cbVt = this.cbCfg->VtableMisses;
        long cbTot = cbSmall + cbLarge + cbMiss + cbNoOld + cbVt;
        string cbStats = this.cbCfg->Stats == 0
            ? "统计关 (/fopt cb stats 开启)"
            : $"复用 小块={cbSmall:N0} 大块={cbLarge:N0} / {cbTot:N0} ({(cbTot > 0 ? 100.0 * (cbSmall + cbLarge) / cbTot : 0):F1}%) | 尺寸变化={cbMiss:N0} 新建={cbNoOld:N0}{(cbVt != 0 ? $" 分配器不匹配={cbVt:N0}" : "")} | " +
              $"暂存 存入={this.cbCfg->StashPuts:N0} 取回={this.cbCfg->StashTakes:N0} 挤出={this.cbCfg->StashEvicts:N0}";
        string stashMode = !this.cbCommitActive ? "暂存未激活" : this.cbCfg->StashEnabled != 0 ? "暂存开" : "暂存关";

        this.chatGui.Print(
            $"[LithiumXIV {Version}] 运行状态:\n" +
            CrowdStatus()+$" cas={dispatch[0]} drain={dispatch[1]} wait={*waitConfig} 首次短停={(uint)waitConfig[1]}\n" +
            $"  single 单任务唤醒={(!this.singleActive ? "未激活" : *this.single != 0 ? "开" : "关")} | pose 骨骼同步={(!this.poseActive ? "未激活" : *this.pose != 0 ? "开" : "关")}\n" +
            $"  1A. 线程池唤醒限流: {(this.wakeHookActive ? (this.wakeCfg->Enabled != 0 ? $"开 (上限={this.wakeCfg->MaxActiveWorkers}, 接力={(this.wakeCfg->ChainEnabled == 2 ? "双路" : this.wakeCfg->ChainEnabled != 0 ? "单路" : "关")})" : "暂停") : "未激活")} | " +
            $"调用={this.wakeCfg->TotalCalls:N0}, 主线程SetEvent={avgWake:F2}次/批, 接力唤醒={avgChain:F2}次/批\n" +
            $"  1B. Worker短自旋: {(this.spinHookActive ? (this.spinCfg->Enabled != 0 ? $"开 ({spinMode})" : "暂停") : "未激活")} | " +
            $"免睡眠={this.spinCfg->SpinSaves:N0}/{spinTot:N0} ({spinRate:F1}%) | 栅栏释放={(this.barrierHookActive ? $"开, {this.spinCfg->BarrierCalls:N0}次" : "未激活")} | TSC={this.tscPerMicro:F0}/us\n" +
            $"  2. 渲染活跃紧凑数组: {(this.notifierHookActive ? (this.notifierCfg->Enabled != 0 ? "开" : "暂停") : "未激活")} notifier={NotifierMode} | " +
            $"Loop1={FormatNotifierCount(this.notifierCfg->ActiveLoop1Count, this.notifierCfg->TotalListCount)}, Loop2={FormatNotifierCount(this.notifierCfg->ActiveLoop2Count, this.notifierCfg->TotalListCount)} | 重建={rebuilds:N0}次{rebuildRate}\n" +
            $"  3. 字体哈希查找快路径 {(this.fontHookActive ? fontMode : "未激活")} | " +
            $"命中={fontHits:N0}/{fontTot:N0} ({fontRate:F2}%)，其中桶内后续节点={this.fontCfg->ChainHits:N0} | " +
            $"回退={fontMisses:N0} | 32 位键命中={wideHits:N0}/{wideLookups:N0}\n" +
            $"  4. 绘制临时缓冲复用: {(this.cbHookActive ? (this.cbCfg->Enabled != 0 ? $"开, {stashMode}, 四路={cbCfg->FourWay}" : "暂停") : "未激活")} | {cbStats}\n" +
            $"  栈展开信息: {this.unwindState}");
    }

    private static string FormatNotifierCount(int active, int total) => active < 0 ? "原版遍历" : $"{active:N0}/{total:N0}";

    private void SetNotifierEnabled(int enabled, bool paired = false)
    {
        // Repeating the current mode must not force a full list rebuild during a benchmark.
        if (this.notifierCfg->Enabled == enabled && this.pairedNotifier == (enabled != 0 && paired)) return;
        nint lockAddr = gameBase + notifierLock;
        NativeMem.EnterCriticalSection(lockAddr);
        try
        {
            this.pairedNotifier = enabled != 0 && paired;
            this.notifierCfg->Dirty = 1;
            this.notifierCfg->Enabled = enabled;
        }
        finally { NativeMem.LeaveCriticalSection(lockAddr); }
    }

    private void ScanNotifierBreakdown()
    {
        int tot, c1, c2;
        nint lockAddr = gameBase + notifierLock;
        NativeMem.EnterCriticalSection(lockAddr);
        try
        {
            // A diagnostic scan must not be counted as rendering work.
            if (measuring == null && this.notifierCfg->Walking == 0) this.RebuildCompactArrays();
            tot = this.notifierCfg->TotalListCount;
            c1 = this.notifierCfg->ActiveLoop1Count;
            c2 = this.notifierCfg->ActiveLoop2Count;
        }
        finally { NativeMem.LeaveCriticalSection(lockAddr); }

        this.chatGui.Print(
            $"[LithiumXIV {Version}] Notifier 紧凑数组过滤结果{(measuring != null ? "（测量中，显示上次快照）" : "")}: 总节点={tot:N0}\n" +
            $"  Loop1 (vfunc[2]): {FormatNotifierCount(c1, tot)}\n" +
            $"  Loop2 (vfunc[1]): {FormatNotifierCount(c2, tot)}");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Unload
    // ---------------------------------------------------------------------------------------------------------------

    public void Dispose()
    {
        lock (this.gate)
        {
            if (this.disposed) return;
            this.disposed = true;
            RefreshUpdates();
            EndWindow();
            report = null;
            if (stubPage != 0)
            {
                Volatile.Write(ref *waitConfig, 0);
                Volatile.Write(ref dispatch[0], 0);
                Volatile.Write(ref dispatch[1], 0);
            }

            try
            {
                if (this.commandRegistered) this.commandManager.RemoveHandler(CommandName);
            }
            finally
            {
                this.UninstallPatches();
            }
        }
    }

    private void UninstallPatches()
    {
        if (this.stubPage == 0) return;

        if (crowd != null)
        {
            Volatile.Write(ref *(int*)CopyConfig,0);
            Volatile.Write(ref *(int*)(CopyConfig+4),0);
            ResetLod();
            Volatile.Write(ref *(int*)(crowd+4),0);
        }
        *this.single = *this.pose = 0;
        this.wakeCfg->Enabled = 0;
        this.wakeCfg->ChainEnabled = 0;
        Interlocked.Exchange(ref wakeCfg->ChainPending, 0);
        this.spinCfg->Enabled = 0;
        this.spinCfg->ForceExitSpin = 1;
        this.fontCfg->Enabled = 0;
        this.cbCfg->Enabled = 0;
        this.cbCfg->StashEnabled = 0;

        // Both notifier walks and mutation stubs enter with the game lock held. Every later walk, including
        // one through a patch we could not restore, will take the disabled path without calling managed code.
        nint lockAddr = gameBase + notifierLock;
        if (this.activeLoop1Mem != 0 || this.activeLoop2Mem != 0)
        {
            NativeMem.EnterCriticalSection(lockAddr);
            try
            {
                this.ReleaseNotifierArrays();
                this.RollbackTo(0);
            }
            finally { NativeMem.LeaveCriticalSection(lockAddr); }
        }
        else
        {
            this.RollbackTo(0);
        }

        wakeHookActive = spinHookActive = barrierHookActive = notifierHookActive = fontHookActive = false;
        cbHookActive = cbCommitActive = singleActive = poseActive = gatherActive = false;
        sampleActive = finishActive = far = behind = false;
        copyAvailable = 0;

        // A worker may resume from an indefinite wait in a published stub long after this instance is gone.
        if (this.stubPublished) ParkForReload();
        else
        {
            this.unwind?.Unregister();
            if (stashTable != 0) { NativeMem.VirtualFree(stashTable, 0, NativeMem.MEM_RELEASE); stashTable = 0; }
            if(crowd!=null){NativeMem.VirtualFree((nint)crowd,0,NativeMem.MEM_RELEASE);crowd=null;}
            NativeMem.VirtualFree(this.stubPage, 0, NativeMem.MEM_RELEASE);
            this.stubPage = 0;
        }
    }

    private void ReleaseNotifierArrays()
    {
        this.notifierCfg->Enabled = 0;
        this.notifierCfg->Dirty = 1;
        this.notifierCfg->RebuildCallbackPtr = 0;
        this.notifierCfg->ActiveLoop1Ptr = 0;
        this.notifierCfg->ActiveLoop2Ptr = 0;
        if (this.activeLoop1Mem != 0) NativeMem.VirtualFree(this.activeLoop1Mem, 0, NativeMem.MEM_RELEASE);
        if (this.activeLoop2Mem != 0) NativeMem.VirtualFree(this.activeLoop2Mem, 0, NativeMem.MEM_RELEASE);
        this.activeLoop1Mem = 0;
        this.activeLoop2Mem = 0;
    }
}
