using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Dalamud.Game.Command;
using Dalamud.Plugin;
using Dalamud.Plugin.Services;

namespace LithiumXIV;

public sealed unsafe class Plugin : IDalamudPlugin
{
    private const string CommandName = "/fopt";
    private static readonly string Version = $"v{typeof(Plugin).Assembly.GetName().Version!.ToString(3)}";
    private const string CommandUsage = "/fopt [status | all on/off | workers <1..16|on|off> | spin <0..50000|on|off> | notifier <on|off|scan> | font <on|tail|off|clear>]";

    // Verified RVAs for FFXIV CN 2026.11.25.0000.0000 (guarded by exact byte signatures)
    private const int SupportedImageSize = 0x03812000;
    private const uint SupportedPeTimestamp = 0x6B05C74F;
    private const uint RvaWakeWorkers      = 0x00610B0; // function entry, first instruction = 5 bytes
    private const uint RvaSetEventIat      = 0x210A678;
    private const uint RvaWorkerSleep      = 0x0060230; // 30B sleep sequence, first instruction = 5 bytes
    private const uint RvaWorkerSleepEnd   = 0x006024E;
    private const uint RvaBarrierCall      = 0x00617F8; // "call Sleep0" inside WaitAllWorkersIdle (0x617B4..0x617FF)
    private const uint RvaSleepZeroFn      = 0x001FE2A0;
    private const uint RvaQueueTail        = 0x28F89B8;
    private const uint RvaQueueHead        = 0x28F89BC;
    private const uint RvaWaitForSingleIat = 0x210A688;

    private const uint RvaNotifierHead     = 0x29009A8;
    private const uint RvaNotifierLock     = 0x29009C0;
    private const uint RvaNotifierInsertExit = 0x0216680;
    private const uint RvaNotifierRemoveExit = 0x02166F2;
    private const uint RvaLeaveCriticalSectionIat = 0x210A668;
    private const uint RvaNotifierLoop1    = 0x0226E88; // 30B
    private const uint RvaNotifierLoop1End = 0x0226EA6;
    private const uint RvaNotifierLoop2    = 0x02272A2; // 32B
    private const uint RvaNotifierLoop2End = 0x02272C2;

    // Known Notifier vfuncs (verified 100% of 19,092 nodes)
    private const uint RvaNoopVf1          = 0x01F1740; // ret 0
    private const uint RvaNoopVf2          = 0x01F1750; // ret 0
    private const uint RvaBuf1Vf1          = 0x021DF20; // flags @ +0x1C (& 0x11)
    private const uint RvaBuf1Vf2          = 0x021DFB0;
    private const uint RvaBuf2Vf1          = 0x021EDC0; // flags @ +0x20 (& 0x11 && !0x40)
    private const uint RvaBuf2Vf2          = 0x021EE50;
    private const uint RvaBuf3Vf1          = 0x021E690; // flags @ +0x1C (& 0x11)
    private const uint RvaBuf3Vf2          = 0x021E720;
    private const uint RvaTexVf1           = 0x021A4E0; // flags @ +0x3C (& 0x100010 == 0x100010)
    private const uint RvaTexVf2           = 0x021A5F0; // flags @ +0x3C (& 0x100010 == 0x100010 || & 0x2000 != 0)

    private const uint RvaFontMapFind      = 0x06E8A60; // function entry, first instruction = 5 bytes (all 4 callers / 8 call sites)
    private const uint RvaFontBucketLookup = 0x06E8AC3;

    // Exact byte guards (whole replaced regions where possible)
    private static readonly byte[] SigWakeWorkers =
    {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xDB, 0x48, 0x8B, 0xF9, 0x39,
        0x59, 0x10, 0x76, 0x47, 0x0F, 0x1F, 0x40, 0x00, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    private static readonly byte[] SigWorkerSleep =
    {
        0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xF0, 0x0F, 0xC1, 0x46, 0x38, 0x83, 0xF8, 0x01, 0x75, 0x11,
        0x48, 0x8B, 0x4E, 0x40, 0xBA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x15, 0x3A, 0xA4, 0x0A, 0x02,
    };
    private static readonly byte[] SigBarrierCall = // at 0x617F4: test al,al; je +7; call Sleep0; jmp loop
        { 0x84, 0xC0, 0x74, 0x07, 0xE8, 0xA3, 0xCA, 0x19, 0x00, 0xEB, 0xC1 };
    private static readonly byte[] SigNotifierInsertExit =
        { 0x48, 0xFF, 0x25, 0xE1, 0x3F, 0xEF, 0x01 };
    private static readonly byte[] SigNotifierRemoveExit =
        { 0x48, 0x8D, 0x0D, 0xC7, 0xA2, 0x6E, 0x02, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0x48, 0xFF, 0x25, 0x63, 0x3F, 0xEF, 0x01 };
    private static readonly byte[] SigNotifierLoop1 =
    {
        0x48, 0x8B, 0x1D, 0x19, 0x9B, 0x6D, 0x02, 0x48, 0x85, 0xDB, 0x74, 0x12, 0x48, 0x8B, 0x03, 0x48,
        0x8B, 0xCB, 0xFF, 0x50, 0x10, 0x48, 0x8B, 0x5B, 0x10, 0x48, 0x85, 0xDB, 0x75, 0xEE,
    };
    private static readonly byte[] SigNotifierLoop2 =
    {
        0x48, 0x8B, 0x1D, 0xFF, 0x96, 0x6D, 0x02, 0x48, 0x85, 0xDB, 0x74, 0x14, 0x66, 0x90, 0x48, 0x8B,
        0x03, 0x48, 0x8B, 0xCB, 0xFF, 0x50, 0x08, 0x48, 0x8B, 0x5B, 0x10, 0x48, 0x85, 0xDB, 0x75, 0xEE,
    };
    private static readonly byte[] SigFontMapFind =
        { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x56, 0x41, 0x56, 0x41, 0x57 };
    private static readonly byte[] SigFontBucketLookup =
    {
        0x48, 0x8B, 0x4D, 0x18, 0x48, 0x8B, 0xD3, 0x48, 0x23, 0x55, 0x30, 0x48, 0x03, 0xD2, 0x48, 0x8B,
        0x44, 0xD1, 0x08, 0x49, 0x3B, 0xC7, 0x74, 0x3C, 0x48, 0x8B, 0x14, 0xD1, 0x41, 0x8B, 0x08, 0x3B,
        0x48, 0x10, 0x74, 0x0E, 0x48, 0x3B, 0xC2, 0x74, 0x28, 0x48, 0x8B, 0x40, 0x08, 0x3B, 0x48, 0x10,
        0x75, 0xF2,
    };

    private const int MaxCompactNodes = 65536;

    // One leaked page near the game image: [config structs][stubs + trampolines]
    private const int StubPageSize = 0x4000;
    private const int CfgWakeOff = 0x000, CfgSpinOff = 0x040, CfgNotifierOff = 0x080, CfgFontOff = 0x0E0;
    private const int CodeStartOff = 0x200;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void RebuildCallbackDelegate();

    private sealed record PatchRecord(string Name, nint Addr, byte[] Orig, byte[] New);

    private readonly ICommandManager commandManager;
    private readonly IChatGui chatGui;
    private readonly IPluginLog log;

    private readonly object gate = new();
    private readonly nint gameBase;
    private readonly nint imageSize;
    private readonly RebuildCallbackDelegate rebuildDelegate; // keeps the unmanaged thunk alive

    private readonly List<PatchRecord> patches = new();

    private nint stubPage;
    private bool stubPublished;
    private bool commandRegistered;
    private int stubCursor;

    private WakeWorkersConfig* wakeCfg;
    private WorkerSpinConfig* spinCfg;
    private NotifierCompactConfig* notifierCfg;
    private FontMapConfig* fontCfg;

    private nint activeLoop1Mem;
    private nint activeLoop2Mem;

    private bool wakeHookActive;
    private bool spinHookActive;
    private bool barrierHookActive;
    private bool notifierHookActive;
    private bool fontHookActive;
    private bool disposed;

    public Plugin(
        ICommandManager commandManager,
        IChatGui chatGui,
        IPluginLog log)
    {
        this.commandManager = commandManager;
        this.chatGui = chatGui;
        this.log = log;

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
            HelpMessage = $"FFXIV 引擎主线程优化 {Version}。{CommandUsage}",
        });
        if (!this.commandRegistered)
        {
            this.log.Error($"[LithiumXIV] Could not register {CommandName}; plugin inactive.");
            return;
        }

        int peOffset = *(int*)(this.gameBase + 0x3C);
        if (this.imageSize != SupportedImageSize || peOffset < 0x40 || peOffset > 0x1000 - 12 ||
            *(uint*)(this.gameBase + peOffset) != 0x00004550 ||
            *(uint*)(this.gameBase + peOffset + 8) != SupportedPeTimestamp)
        {
            this.log.Warning("[LithiumXIV] Unsupported FFXIV client image; all patches skipped.");
            return;
        }

        lock (this.gate)
            this.InstallAllPatches();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Patch helpers
    // ---------------------------------------------------------------------------------------------------------------

    private bool AllocStubPage()
    {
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
        this.stubCursor = CodeStartOff;
        return true;
    }

    private nint PlaceCode(byte[] code)
    {
        this.stubCursor = (this.stubCursor + 15) & ~15;
        if (this.stubCursor + code.Length > StubPageSize)
            throw new InvalidOperationException("stub page exhausted");
        nint dst = this.stubPage + this.stubCursor;
        NativeMem.CopyToExec(dst, code);
        this.stubCursor += code.Length;
        return dst;
    }

    private bool ApplyPatch(string name, nint addr, byte[] newBytes, byte[] expected)
    {
        var patch = new PatchRecord(name, addr, expected, newBytes);
        this.patches.EnsureCapacity(this.patches.Count + 1);
        if (!NativeMem.TryAtomicPatch(addr, newBytes, expected, out _))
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

    private void RollbackTo(int mark)
    {
        for (int i = this.patches.Count - 1; i >= mark; i--)
        {
            var p = this.patches[i];
            if (!NativeMem.TryAtomicPatch(p.Addr, p.Orig, p.New, out _) && !NativeMem.VerifyBytes(p.Addr, p.Orig))
                this.log.Warning($"[LithiumXIV] Could not restore '{p.Name}'. Its stub remains mapped; restart the game before reloading the plugin.");
            this.patches.RemoveAt(i);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Installation
    // ---------------------------------------------------------------------------------------------------------------

    private void InstallAllPatches()
    {
        if (this.disposed) return;

        try
        {
            if (!this.AllocStubPage()) return;

            this.InstallWakeWorkersHook();
            this.InstallBarrierHook();
            if (this.wakeHookActive && this.barrierHookActive)
                this.InstallWorkerSpinHook();
            this.InstallNotifierCompactHooks();
            this.InstallFontMapHook();

            this.log.Information(
                $"[LithiumXIV {Version}] Installed: Workers={this.wakeHookActive}, WorkerSpin={this.spinHookActive}, Barrier={this.barrierHookActive}, NotifierCompact={this.notifierHookActive}, FontMap={this.fontHookActive}");
        }
        catch (Exception ex)
        {
            this.log.Error(ex, $"[LithiumXIV {Version}] Exception during InstallAllPatches; rolling back.");
            this.UninstallPatches();
            this.wakeHookActive = this.spinHookActive = this.barrierHookActive = this.notifierHookActive = this.fontHookActive = false;
        }
    }

    private void InstallWakeWorkersHook()
    {
        nint target = this.gameBase + (nint)RvaWakeWorkers;
        if (!NativeMem.VerifyBytes(target, SigWakeWorkers))
        {
            this.log.Warning("[LithiumXIV] WakeWorkers sig mismatch; skipped.");
            return;
        }

        nint tramp = this.PlaceCode(NativeMem.BuildTrampolineBytes(target, SigWakeWorkers.AsSpan(0, 5)));

        this.wakeCfg->Enabled = 1;
        this.wakeCfg->MaxActiveWorkers = 6; // 6 active physical workers paired with spin-wait
        this.wakeCfg->SetEventIatAddr = (ulong)(this.gameBase + (nint)RvaSetEventIat);
        this.wakeCfg->OrigTrampoline = (ulong)tramp;

        nint stub = this.PlaceCode(StubBuilders.BuildWakeWorkersStub((ulong)this.wakeCfg, (ulong)this.spinCfg));
        this.wakeHookActive = this.ApplyJmpPatch("WakeWorkers", target, stub, SigWakeWorkers);
    }

    private void InstallWorkerSpinHook()
    {
        nint target = this.gameBase + (nint)RvaWorkerSleep;
        if (!NativeMem.VerifyBytes(target, SigWorkerSleep))
        {
            this.log.Warning("[LithiumXIV] WorkerSleep sig mismatch; skipped.");
            return;
        }

        this.spinCfg->Enabled = 1;
        this.spinCfg->SpinIterations = 4000; // ~200us pause spin keeps workers awake across intra-frame micro-batches
        this.spinCfg->QueueHeadAddr = (ulong)(this.gameBase + (nint)RvaQueueHead);
        this.spinCfg->QueueTailAddr = (ulong)(this.gameBase + (nint)RvaQueueTail);
        this.spinCfg->WaitForSingleIat = (ulong)(this.gameBase + (nint)RvaWaitForSingleIat);

        nint stub = this.PlaceCode(StubBuilders.BuildWorkerSpinStub((ulong)this.spinCfg, (ulong)(this.gameBase + (nint)RvaWorkerSleepEnd)));
        this.spinHookActive = this.ApplyJmpPatch("WorkerSpin", target, stub, SigWorkerSleep);
    }

    private void InstallBarrierHook()
    {
        if (!this.wakeHookActive) return;

        nint sigAddr = this.gameBase + (nint)RvaBarrierCall - 4;
        if (!NativeMem.VerifyBytes(sigAddr, SigBarrierCall))
        {
            this.log.Warning("[LithiumXIV] Idle-barrier call-site sig mismatch; WorkerSpin skipped.");
            return;
        }

        nint callSite = this.gameBase + (nint)RvaBarrierCall;
        nint stub = this.PlaceCode(StubBuilders.BuildBarrierSleepStub((ulong)this.spinCfg, (ulong)(this.gameBase + (nint)RvaSleepZeroFn)));

        long rel = (long)stub - ((long)callSite + 5);
        if (rel < int.MinValue || rel > int.MaxValue) return;
        var newRel = BitConverter.GetBytes((int)rel);
        this.barrierHookActive = this.ApplyPatch("IdleBarrierSleep0", callSite + 1, newRel, SigBarrierCall[5..9]);
    }

    private void InstallNotifierCompactHooks()
    {
        nint loop1 = this.gameBase + (nint)RvaNotifierLoop1;
        nint loop2 = this.gameBase + (nint)RvaNotifierLoop2;
        nint insert = this.gameBase + (nint)RvaNotifierInsertExit;
        nint remove = this.gameBase + (nint)RvaNotifierRemoveExit;
        if (!NativeMem.VerifyBytes(loop1, SigNotifierLoop1) || !NativeMem.VerifyBytes(loop2, SigNotifierLoop2) ||
            !NativeMem.VerifyBytes(insert, SigNotifierInsertExit) || !NativeMem.VerifyBytes(remove, SigNotifierRemoveExit))
        {
            this.log.Warning("[LithiumXIV] Notifier signatures changed; skipped.");
            return;
        }

        this.activeLoop1Mem = NativeMem.VirtualAlloc(0, (nuint)(MaxCompactNodes * sizeof(nint)), NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        this.activeLoop2Mem = NativeMem.VirtualAlloc(0, (nuint)(MaxCompactNodes * sizeof(nint)), NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        if (this.activeLoop1Mem == 0 || this.activeLoop2Mem == 0)
        {
            this.ReleaseNotifierArrays();
            this.log.Warning("[LithiumXIV] Could not allocate notifier arrays; skipped.");
            return;
        }

        nint lockAddr = this.gameBase + (nint)RvaNotifierLock;
        this.notifierCfg->HeadPtrAddr = (ulong)(this.gameBase + (nint)RvaNotifierHead);
        this.notifierCfg->RebuildCallbackPtr = (ulong)Marshal.GetFunctionPointerForDelegate(this.rebuildDelegate);
        this.notifierCfg->ActiveLoop1Ptr = (ulong)this.activeLoop1Mem;
        this.notifierCfg->ActiveLoop2Ptr = (ulong)this.activeLoop2Mem;

        nint stub1 = this.PlaceCode(StubBuilders.BuildNotifierCompactStub((ulong)this.notifierCfg, true, (ulong)(this.gameBase + (nint)RvaNotifierLoop1End)));
        nint stub2 = this.PlaceCode(StubBuilders.BuildNotifierCompactStub((ulong)this.notifierCfg, false, (ulong)(this.gameBase + (nint)RvaNotifierLoop2End)));
        nint insertStub = this.PlaceCode(StubBuilders.BuildNotifierInsertExitStub((ulong)this.notifierCfg, (ulong)(this.gameBase + (nint)RvaLeaveCriticalSectionIat)));
        nint removeStub = this.PlaceCode(StubBuilders.BuildNotifierRemoveExitStub((ulong)this.notifierCfg, (ulong)lockAddr, (ulong)(remove + 7)));

        NativeMem.EnterCriticalSection(lockAddr);
        try
        {
            int mark = this.patches.Count;
            if (!this.ApplyJmpPatch("NotifierInsertExit", insert, insertStub, SigNotifierInsertExit) ||
                !this.ApplyJmpPatch("NotifierRemoveExit", remove, removeStub, SigNotifierRemoveExit) ||
                !this.ApplyJmpPatch("NotifierLoop1", loop1, stub1, SigNotifierLoop1) ||
                !this.ApplyJmpPatch("NotifierLoop2", loop2, stub2, SigNotifierLoop2))
            {
                this.RollbackTo(mark);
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

        ulong baseAddr = (ulong)this.gameBase;
        ulong noop1 = baseAddr + RvaNoopVf1;
        ulong noop2 = baseAddr + RvaNoopVf2;
        ulong buf1Vf1 = baseAddr + RvaBuf1Vf1, buf1Vf2 = baseAddr + RvaBuf1Vf2;
        ulong buf2Vf1 = baseAddr + RvaBuf2Vf1, buf2Vf2 = baseAddr + RvaBuf2Vf2;
        ulong buf3Vf1 = baseAddr + RvaBuf3Vf1, buf3Vf2 = baseAddr + RvaBuf3Vf2;
        ulong texVf1  = baseAddr + RvaTexVf1,  texVf2  = baseAddr + RvaTexVf2;

        ulong* arr1 = (ulong*)this.activeLoop1Mem;
        ulong* arr2 = (ulong*)this.activeLoop2Mem;
        int c1 = 0, c2 = 0, total = 0;
        bool overflow1 = false, overflow2 = false;

        byte* node = *(byte**)(this.gameBase + (nint)RvaNotifierHead);
        while (node != null && total < 200000)
        {
            total++;
            ulong* vt = *(ulong**)node;
            if (vt != null)
            {
                ulong vf1 = vt[1];
                ulong vf2 = vt[2];

                // Loop1 (vfunc[2]) filter
                bool active1 = true;
                if (vf2 == noop2) active1 = false;
                else if (vf2 == buf1Vf2 || vf2 == buf3Vf2) active1 = ((*(uint*)(node + 0x1C)) & 0x11u) != 0;
                else if (vf2 == buf2Vf2) { uint fl = *(uint*)(node + 0x20); active1 = (fl & 0x11u) != 0 && (fl & 0x40u) == 0; }
                else if (vf2 == texVf2)  { uint fl = *(uint*)(node + 0x3C); active1 = ((fl & 0x100010u) == 0x100010u) || ((fl & 0x2000u) != 0); }

                if (active1)
                {
                    if (c1 < MaxCompactNodes) arr1[c1++] = (ulong)node;
                    else overflow1 = true;
                }

                // Loop2 (vfunc[1]) filter
                bool active2 = true;
                if (vf1 == noop1) active2 = false;
                else if (vf1 == buf1Vf1 || vf1 == buf3Vf1) active2 = ((*(uint*)(node + 0x1C)) & 0x11u) != 0;
                else if (vf1 == buf2Vf1) { uint fl = *(uint*)(node + 0x20); active2 = (fl & 0x11u) != 0 && (fl & 0x40u) == 0; }
                else if (vf1 == texVf1)  { uint fl = *(uint*)(node + 0x3C); active2 = (fl & 0x100010u) == 0x100010u; }

                if (active2)
                {
                    if (c2 < MaxCompactNodes) arr2[c2++] = (ulong)node;
                    else overflow2 = true;
                }
            }

            node = *(byte**)(node + 0x10);
        }

        this.notifierCfg->TotalListCount = total;
        this.notifierCfg->ActiveLoop1Count = overflow1 || node != null ? -1 : c1;
        this.notifierCfg->ActiveLoop2Count = overflow2 || node != null ? -1 : c2;
        this.notifierCfg->Dirty = 0;
    }

    private void InstallFontMapHook()
    {
        nint target = this.gameBase + (nint)RvaFontMapFind;
        if (!NativeMem.VerifyBytes(target, SigFontMapFind) ||
            !NativeMem.VerifyBytes(this.gameBase + (nint)RvaFontBucketLookup, SigFontBucketLookup))
        {
            this.log.Warning("[LithiumXIV] FontMapFind (0x06E8A60) sig mismatch; skipped.");
            return;
        }

        nint tramp = this.PlaceCode(NativeMem.BuildTrampolineBytes(target, SigFontMapFind.AsSpan(0, 5)));

        this.fontCfg->Enabled = FontMapConfig.FullBucket;
        this.fontCfg->HashPrefixTable = (ulong)this.PlaceCode(StubBuilders.BuildFontHashPrefixTable());
        this.fontCfg->OrigTrampoline = (ulong)tramp;

        nint stub = this.PlaceCode(StubBuilders.BuildFontMapStub((ulong)this.fontCfg));
        this.fontHookActive = this.ApplyJmpPatch("FontMap", target, stub, SigFontMapFind);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Commands
    // ---------------------------------------------------------------------------------------------------------------

    private void OnCommand(string command, string args)
    {
        lock (this.gate)
            this.HandleCommand(args);
    }

    private void HandleCommand(string args)
    {
        if (this.disposed) return;
        if (this.stubPage == 0)
        {
            this.chatGui.PrintError($"[LithiumXIV {Version}] 未安装 (签名不匹配或无法分配内存)。");
            return;
        }

        var parts = args.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts[0].Equals("status", StringComparison.OrdinalIgnoreCase))
        {
            this.PrintStatus();
            return;
        }

        string sub = parts[0].ToLowerInvariant();
        string val = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";

        switch (sub)
        {
            case "all":
                if (val is not ("on" or "1" or "off" or "0")) { this.chatGui.Print("用法: /fopt all <on | off>"); return; }
                int on = (val == "on" || val == "1") ? 1 : 0;
                if (this.wakeHookActive) this.wakeCfg->Enabled = on;
                if (this.spinHookActive) this.spinCfg->Enabled = on;
                if (this.notifierHookActive) this.SetNotifierEnabled(on);
                if (this.fontHookActive) this.fontCfg->Enabled = on == 1 ? FontMapConfig.FullBucket : FontMapConfig.Disabled;
                this.chatGui.Print($"[LithiumXIV {Version}] 已{(on == 1 ? "全部开启" : "全部暂停")}。");
                this.PrintStatus();
                break;

            case "workers":
                if (!this.wakeHookActive) { this.chatGui.PrintError("Workers Hook 未激活。"); return; }
                if (val == "on") this.wakeCfg->Enabled = 1;
                else if (val == "off") this.wakeCfg->Enabled = 0;
                else if (int.TryParse(val, out int n) && n >= 1 && n <= 16) { this.wakeCfg->MaxActiveWorkers = n; this.wakeCfg->Enabled = 1; }
                else { this.chatGui.Print("用法: /fopt workers <1..16 | on | off>"); return; }
                this.wakeCfg->TotalCalls = 0;
                this.wakeCfg->SetEventCalls = 0;
                this.PrintStatus();
                break;

            case "spin":
                if (!this.spinHookActive) { this.chatGui.PrintError("WorkerSpin Hook 未激活。"); return; }
                if (val == "on") this.spinCfg->Enabled = 1;
                else if (val == "off") this.spinCfg->Enabled = 0;
                else if (int.TryParse(val, out int sp) && sp >= 0 && sp <= 50000) { this.spinCfg->SpinIterations = sp; this.spinCfg->Enabled = sp > 0 ? 1 : 0; }
                else { this.chatGui.Print("用法: /fopt spin <0..50000 | on | off> (推荐 2000~6000)"); return; }
                this.spinCfg->SpinSaves = 0;
                this.spinCfg->KernelSleeps = 0;
                this.wakeCfg->TotalCalls = 0;
                this.wakeCfg->SetEventCalls = 0;
                this.PrintStatus();
                break;

            case "notifier":
                if (!this.notifierHookActive) { this.chatGui.PrintError("Notifier Hook 未激活。"); return; }
                if (val == "on") { this.SetNotifierEnabled(1); this.PrintStatus(); }
                else if (val == "off") { this.SetNotifierEnabled(0); this.PrintStatus(); }
                else if (val == "scan") { this.ScanNotifierBreakdown(); }
                else this.chatGui.Print("用法: /fopt notifier <on | off | scan>");
                break;

            case "font":
                if (!this.fontHookActive) { this.chatGui.PrintError("FontMap Hook 未激活。"); return; }
                if (val == "on") { this.fontCfg->Enabled = FontMapConfig.FullBucket; this.PrintStatus(); }
                else if (val == "tail") { this.fontCfg->Enabled = FontMapConfig.TailOnly; this.PrintStatus(); }
                else if (val == "off") { this.fontCfg->Enabled = FontMapConfig.Disabled; this.PrintStatus(); }
                else if (val == "clear")
                {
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
                this.chatGui.Print(CommandUsage);
                break;
        }
    }

    private void PrintStatus()
    {
        double avgWake = this.wakeCfg->TotalCalls > 0 ? (double)this.wakeCfg->SetEventCalls / this.wakeCfg->TotalCalls : 0;
        long spinTot = this.spinCfg->SpinSaves + this.spinCfg->KernelSleeps;
        double spinRate = spinTot > 0 ? 100.0 * this.spinCfg->SpinSaves / spinTot : 0;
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

        this.chatGui.Print(
            $"[LithiumXIV {Version}] 运行状态:\n" +
            $"  1A. 线程池唤醒限流 (0x610B0): {(this.wakeHookActive ? (this.wakeCfg->Enabled != 0 ? $"开 (上限={this.wakeCfg->MaxActiveWorkers})" : "暂停") : "未激活")} | " +
            $"调用={this.wakeCfg->TotalCalls:N0}, 平均SetEvent={avgWake:F2}次/批\n" +
            $"  1B. Worker短自旋 (0x60230): {(this.spinHookActive ? (this.spinCfg->Enabled != 0 ? $"开 (iters={this.spinCfg->SpinIterations})" : "暂停") : "未激活")} | " +
            $"免睡眠={this.spinCfg->SpinSaves:N0}/{spinTot:N0} ({spinRate:F1}%) | 栅栏释放={(this.barrierHookActive ? $"开, {this.spinCfg->BarrierCalls:N0}次" : "未激活")}\n" +
            $"  2. 渲染活跃紧凑数组 (0x2267E0): {(this.notifierHookActive ? (this.notifierCfg->Enabled != 0 ? "开" : "暂停") : "未激活")} | " +
            $"Loop1={FormatNotifierCount(this.notifierCfg->ActiveLoop1Count, this.notifierCfg->TotalListCount)}, Loop2={FormatNotifierCount(this.notifierCfg->ActiveLoop2Count, this.notifierCfg->TotalListCount)}\n" +
            $"  3. 字体哈希查找快路径 (0x6E8A60) {(this.fontHookActive ? fontMode : "未激活")} | " +
            $"命中={fontHits:N0}/{fontTot:N0} ({fontRate:F2}%)，其中桶内后续节点={this.fontCfg->ChainHits:N0} | " +
            $"回退={fontMisses:N0} | 32 位键命中={wideHits:N0}/{wideLookups:N0}");
    }

    private static string FormatNotifierCount(int active, int total) => active < 0 ? "原版遍历" : $"{active:N0}/{total:N0}";

    private void SetNotifierEnabled(int enabled)
    {
        nint lockAddr = this.gameBase + (nint)RvaNotifierLock;
        NativeMem.EnterCriticalSection(lockAddr);
        try
        {
            this.notifierCfg->Dirty = 1;
            this.notifierCfg->Enabled = enabled;
        }
        finally { NativeMem.LeaveCriticalSection(lockAddr); }
    }

    private void ScanNotifierBreakdown()
    {
        int tot, c1, c2;
        nint lockAddr = this.gameBase + (nint)RvaNotifierLock;
        NativeMem.EnterCriticalSection(lockAddr);
        try
        {
            if (this.notifierCfg->Walking == 0) this.RebuildCompactArrays();
            tot = this.notifierCfg->TotalListCount;
            c1 = this.notifierCfg->ActiveLoop1Count;
            c2 = this.notifierCfg->ActiveLoop2Count;
        }
        finally { NativeMem.LeaveCriticalSection(lockAddr); }

        this.chatGui.Print(
            $"[LithiumXIV {Version}] Notifier 紧凑数组过滤结果: 总节点={tot:N0}\n" +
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

        this.wakeCfg->Enabled = 0;
        this.spinCfg->Enabled = 0;
        this.spinCfg->ForceExitSpin = 1;
        this.fontCfg->Enabled = 0;

        // Both notifier walks and mutation stubs enter with the game lock held. Every later walk, including
        // one through a patch we could not restore, will take the disabled path without calling managed code.
        nint lockAddr = this.gameBase + (nint)RvaNotifierLock;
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

        // A worker may resume from an indefinite wait in a published stub long after this instance is gone.
        if (!this.stubPublished)
        {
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
