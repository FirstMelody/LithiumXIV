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
    private const string Version = "v2.5.13";
    private const string CommandUsage = "/fopt [status | ways on/off | cas on/off | drain on/off | bench <2..30|stop> | wait on/off | all on/off | lod on/off | cull on/off | gather on/legacy/off | single on/off | copy on/off/local/bind/stats | pose on/off | workers <1..16|on|off> | chain <on|dual|off> | spin <微秒|iter N|on|off> | cb <on|off|stats|clear> | notifier <on|paired|legacy|off|scan> | font <on|tail|off|clear>]";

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

    private const uint RvaCbAcquire        = 0x021DA50; // per-draw staging buffer (free + alloc under the allocator lock)
    private const uint RvaCbReuseSite      = 0x021DAAA; // mov rdx,[rbx+88h] (7 bytes)
    private const uint RvaCbEpilog         = 0x021DAF2;
    private const uint RvaCbCont           = 0x021DAB1;
    private const uint RvaAllocHolder      = 0x28FE958;
    private const uint RvaSmallAllocVtable = 0x2153BB8;
    private const uint RvaAllocWrapperVtable = 0x2153C58; // forwards to the small-block allocator at +0x90
    private const uint AllocWrapperInner = 0x90;
    private const uint RvaCbCommit         = 0x0232080; // batch commit: UpdateSubresource, then free the staging block
    private const uint RvaCbCommitSite     = 0x02320F0; // mov rdx,[rbx+88h] (7 bytes)
    private const uint RvaCbCommitBack     = 0x02320F7;
    private const uint RvaCbCommitFree     = 0x02320FC;
    private const uint RvaCbCommitSkip     = 0x0232130;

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

    private static readonly byte[] SigCbAcquire =
    {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0x8B, 0x49, 0x38,
        0x41, 0x8B, 0xF8, 0x45, 0x85, 0xC0, 0x75, 0x04, 0x8B, 0xF9, 0x2B, 0xFA, 0x8D, 0x04, 0x3A, 0x3B,
        0xC8, 0x0F, 0x82, 0x86, 0x00, 0x00, 0x00, 0x8B, 0x4B, 0x3C, 0xF6, 0xC1, 0x03, 0x74, 0x06, 0x41,
        0xF6, 0xC1, 0x01, 0x75, 0x78, 0x8B, 0x05, 0x29, 0x2F, 0x6E, 0x02, 0x48, 0x83, 0x7C, 0xC3, 0x40,
        0x00, 0x74, 0x6A, 0xF6, 0xC1, 0x11, 0x74, 0x12, 0x48, 0x8B, 0x83, 0x90, 0x00, 0x00, 0x00, 0x48,
        0x8B, 0x5C, 0x24, 0x30, 0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3, 0x48, 0x8B, 0x93, 0x88, 0x00, 0x00,
        0x00, 0x48, 0x85, 0xD2, 0x74, 0x1C, 0x48, 0x8B, 0x05, 0x9B, 0x0E, 0x6E, 0x02, 0x48, 0x8B, 0x48,
        0x10, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x20, 0x48, 0xC7, 0x83, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x48, 0x8B, 0x05, 0x7F, 0x0E, 0x6E, 0x02, 0x41, 0xB8, 0x10, 0x00, 0x00, 0x00, 0x8B,
        0xD7, 0x48, 0x8B, 0x48, 0x10, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x10, 0x48, 0x89, 0x83, 0x88, 0x00,
        0x00, 0x00, 0x48, 0x8B, 0x5C, 0x24, 0x30, 0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3, 0x48, 0x8B, 0x5C,
        0x24, 0x30, 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3,
    };

    private static readonly byte[] SigCbCommit =
    {
        0x45, 0x85, 0xC0, 0x0F, 0x84, 0xCF, 0x00, 0x00, 0x00, 0x48, 0x89, 0x7C, 0x24, 0x20, 0x41, 0x56,
        0x48, 0x83, 0xEC, 0x40, 0x4C, 0x8B, 0xB1, 0xB8, 0x17, 0x00, 0x00, 0x48, 0x8B, 0xFA, 0x48, 0x89,
        0x5C, 0x24, 0x50, 0x48, 0x89, 0x6C, 0x24, 0x58, 0x33, 0xED, 0x48, 0x89, 0x74, 0x24, 0x60, 0x41,
        0x8B, 0xF0, 0x48, 0x8B, 0x1F, 0x48, 0x85, 0xDB, 0x74, 0x5C, 0x48, 0x8B, 0x8B, 0x88, 0x00, 0x00,
        0x00, 0x48, 0x85, 0xC9, 0x74, 0x6A, 0x8B, 0x15, 0xE4, 0xE8, 0x6C, 0x02, 0x45, 0x33, 0xC9, 0x49,
        0x8B, 0x06, 0x45, 0x33, 0xC0, 0x89, 0x6C, 0x24, 0x30, 0x89, 0x6C, 0x24, 0x28, 0x48, 0x8B, 0x54,
        0xD3, 0x40, 0x48, 0x89, 0x4C, 0x24, 0x20, 0x49, 0x8B, 0xCE, 0xFF, 0x90, 0x80, 0x01, 0x00, 0x00,
        0x48, 0x8B, 0x93, 0x88, 0x00, 0x00, 0x00, 0x48, 0x85, 0xD2, 0x74, 0x34, 0x48, 0x8B, 0x05, 0x55,
        0xC8, 0x6C, 0x02, 0x48, 0x8B, 0x48, 0x10, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x20, 0x48, 0x89, 0xAB,
        0x88, 0x00, 0x00, 0x00, 0xEB, 0x1A, 0x48, 0x8B, 0x4F, 0x08, 0x48, 0x85, 0xC9, 0x74, 0x11, 0x48,
        0x39, 0xA9, 0xA0, 0x00, 0x00, 0x00, 0x74, 0x08, 0x49, 0x8B, 0xD6, 0xE8, 0x90, 0x5E, 0xFE, 0xFF,
        0x48, 0x83, 0xC7, 0x18, 0x48, 0x83, 0xEE, 0x01, 0x0F, 0x85, 0x74, 0xFF, 0xFF, 0xFF, 0x48, 0x8B,
        0x74, 0x24, 0x60, 0x48, 0x8B, 0x6C, 0x24, 0x58, 0x48, 0x8B, 0x5C, 0x24, 0x50, 0x48, 0x8B, 0x7C,
        0x24, 0x68, 0x48, 0x83, 0xC4, 0x40, 0x41, 0x5E, 0xC3,
    };

    private const int MaxCompactNodes = 65536;
    private const int DefaultSpinMicros = 25;

    // One leaked page near the game image: [config structs][stubs + trampolines]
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
        if (LodActive) framework.Update+=UpdateLod;
        if (this.stubPage != 0) framework.Update+=UpdateBenchmark;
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
        this.cbCfg = (CbReuseConfig*)(this.stubPage + CfgCbOff);
        this.single = (int*)(this.stubPage + 0x1C0);
        this.pose = (int*)(this.stubPage + 0x1C4);
        waitConfig = (int*)(this.stubPage + 0x1C8);
        dispatch = (int*)(this.stubPage + 0x1D0); // 16 bytes, code starts at 0x200
        this.stubCursor = CodeStartOff;
        this.unwind = new UnwindRegistrar(this.stubPage, StubPageSize, CodeEndOff);
        return true;
    }

    private nint PlaceCode(byte[] code)
    {
        this.stubCursor = (this.stubCursor + 15) & ~15;
        if (this.stubCursor + code.Length > CodeEndOff)
            throw new InvalidOperationException("stub page exhausted");
        nint dst = this.stubPage + this.stubCursor;
        NativeMem.CopyToExec(dst, code);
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
            if (this.wakeHookActive && !this.spinHookActive)
                this.wakeCfg->ChainEnabled = 0; // relays run in the spin stub
            this.InstallNotifierCompactHooks();
            this.InstallFontMapHook();
            this.InstallCbReuseHook();

            var extra = new List<(string name,nint site,nint stub,byte[] expected)>();
            void Prepare(string name, int start, int length, string hash, int offset, byte[] code)
            {
                var body = new ReadOnlySpan<byte>((void*)(this.gameBase + start), length);
                if (!System.Security.Cryptography.SHA256.HashData(body).AsSpan().SequenceEqual(Convert.FromHexString(hash)))
                {
                    this.log.Warning($"[LithiumXIV] {name} signature mismatch, skipped.");
                    return;
                }
                nint site = this.gameBase + start + offset;
                nint stub = this.PlaceCode(code);
                // The pose frame saves XMM6 only after the entry check. Use the matching parent
                // unwind ranges on each side of that instruction.
                int split = name == "Pose" ? GeneratedStubs.Pose_Split : code.Length;
                var reason = this.unwind!.Add(stub, split, NoUnwind, name is "Finish" or "LocalCopy" or "BindCopy" ? 0 : site);
                if (reason == null && split < code.Length)
                    reason = this.unwind.Add(stub + split, code.Length - split, NoUnwind, this.gameBase + 0x1EFCEE0);
                if (reason != null) { this.log.Warning($"{name} skipped: {reason}"); return; }
                extra.Add((name,site,stub,body.Slice(offset,5).ToArray()));
            }
            Prepare("Single", 0x618FA, 0xD5, "1feff34611e537f01acfb84eabee34660e9e0ebd4163e9122dec0c48874c9786", 0,
                StubBuilders.Single((ulong)this.single,(ulong)this.gameBase));
            if (System.Runtime.Intrinsics.X86.Avx.IsSupported &&
                NativeMem.VerifyBytes(this.gameBase+0x28E3300, Convert.FromHexString("0000003F0000003F0000003F0000003F")))
                Prepare("Pose", 0x1EFCEB0, 0x1B6, "cf7d63c5a6d3bd7efe1dfcb36f4cbed91002b070a0d02568f2a9f1dcb077d76e", 0x20,
                    StubBuilders.Pose((ulong)this.pose,(ulong)this.gameBase));
            crowd=(byte*)NativeMem.VirtualAlloc(0,ArenaBytes,NativeMem.MEM_COMMIT|NativeMem.MEM_RESERVE,NativeMem.PAGE_READWRITE);
            if(crowd!=null){
                if (System.Runtime.Intrinsics.X86.Avx.IsSupported)
                {
                    Prepare("LocalCopy",0x1EFCB20,0x5B,"B77CD96E0687C7F37F0A71F44E2A82520313DC98B168B998F36C7E52E9D99D8C",0x19,
                        StubBuilders.LocalCopy((ulong)CopyConfig,(ulong)gameBase));
                    Prepare("BindCopy",0x1EFDA60,0x8F,"75E20CAA3FDAAC3BBDBA84C8CF5AC278C9999EA4976D3B912F34281D2D8B7551",0x18,
                        StubBuilders.BindCopy((ulong)CopyConfig,(ulong)gameBase));
                }
                Prepare("Finish",0x258E40,0xBB,"a62276f75813fcada5da93a48198d31e41cdde161dddf9e140597d6682570501",0,StubBuilders.Finish((ulong)crowd,(ulong)gameBase));
                Prepare("Sample",0x25D520,0x2CD,"1edf39f65cc7330be970304ef1f923d5413f49fd31805367b5bc406c73ddb325",0xB1,StubBuilders.Sample((ulong)crowd,(ulong)gameBase));
                Prepare("Gather",0x23BBB0,0x21B,"21446728ff4f0f48e09bc0b245048b4f629737c72d7eebefd559bcd19efd8368",0x98,StubBuilders.Gather((ulong)crowd,(ulong)gameBase));
            }
            string? err = this.unwind!.Register();
            if (err == null)
            {
                foreach (var item in extra)
                {
                    if (!this.ApplyJmpPatch(item.name,item.site,item.stub,item.expected)) continue;
                    if (item.name == "Single") { this.singleActive = true; *this.single = 1; }
                    else if(item.name=="Finish")finishActive=true;
                    else if(item.name=="Sample")sampleActive=true;
                    else if(item.name=="Gather")gatherActive=true;
                    else if (item.name == "LocalCopy") copyAvailable |= 1;
                    else if (item.name == "BindCopy") copyAvailable |= 2;
                    else if (item.name == "Pose") { this.poseActive = true; *this.pose = 1; }
                }
            }
            SetAllEnabled(true);
            this.unwindState = err ?? $"{this.unwind.Count} 段";
            if (err != null) this.log.Warning($"[LithiumXIV] Unwind table not registered: {err}");

            this.log.Information(
                $"[LithiumXIV {Version}] Installed: CopyReady={copyAvailable}, LodReady={LodActive}, GatherReady={gatherActive}, Single={this.singleActive}, Pose={this.poseActive}, Workers={this.wakeHookActive}, WorkerSpin={this.spinHookActive} (TSC {this.tscPerMicro:F1}/us), Barrier={this.barrierHookActive}, NotifierCompact={this.notifierHookActive}, FontMap={this.fontHookActive}, CbReuse={this.cbHookActive}, CbStash={this.cbCommitActive}, Unwind={this.unwindState}");
        }
        catch (Exception ex)
        {
            this.log.Error(ex, $"[LithiumXIV {Version}] Exception during InstallAllPatches; rolling back.");
            this.UninstallPatches();
            this.wakeHookActive = this.spinHookActive = this.barrierHookActive = this.notifierHookActive = this.fontHookActive = this.cbHookActive = false;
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
        this.wakeCfg->ChainEnabled = 1;

        nint stub = this.PlaceStub("WakeWorkers", StubBuilders.BuildWakeWorkersStub((ulong)this.wakeCfg, (ulong)this.spinCfg, (ulong)dispatch), GeneratedStubs.Wake_Unwind, 0);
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

        this.tscPerMicro = this.CalibrateTsc();
        this.spinCfg->Enabled = 1;
        this.spinCfg->SpinIterations = 4000; // fallback when the TSC could not be calibrated
        this.spinCfg->SpinTicks = this.tscPerMicro > 0 ? (ulong)(DefaultSpinMicros * this.tscPerMicro) : 0;
        this.spinCfg->QueueHeadAddr = (ulong)(this.gameBase + (nint)RvaQueueHead);
        this.spinCfg->QueueTailAddr = (ulong)(this.gameBase + (nint)RvaQueueTail);
        this.spinCfg->WaitForSingleIat = (ulong)(this.gameBase + (nint)RvaWaitForSingleIat);

        byte[] code = StubBuilders.BuildWorkerSpinStub((ulong)this.spinCfg, (ulong)this.wakeCfg, (ulong)(this.gameBase + (nint)RvaWorkerSleepEnd), (ulong)dispatch);
        nint stub = this.PlaceCode(code);
        // Spin and sleep run in the worker loop's frame; only the relay section pushes a frame of its own.
        const int split = GeneratedStubs.WorkerSleep_Split;
        this.DescribeStub("WorkerSpin", stub, split, NoUnwind, target);
        this.DescribeStub("WorkerSpinRelay", stub + split, code.Length - split, StubBuilders.ShiftUnwind(GeneratedStubs.WorkerSleep_Unwind, split), target);
        this.spinHookActive = this.ApplyJmpPatch("WorkerSpin", target, stub, SigWorkerSleep);
    }

    private void InstallBarrierHook()
    {
        if (!this.wakeHookActive) return;

        nint sigAddr = this.gameBase + (nint)RvaBarrierCall - 4;
        if (!NativeMem.VerifyBytes(sigAddr, SigBarrierCall) ||
            !NativeMem.VerifyBytes(this.gameBase + (nint)RvaSleepZeroFn, new byte[]{0x33,0xC9,0x48,0xFF,0x25,0xC7,0xC2,0xF0,0x01}))
        {
            this.log.Warning("[LithiumXIV] Idle-barrier call-site sig mismatch; WorkerSpin skipped.");
            return;
        }

        nint callSite = this.gameBase + (nint)RvaBarrierCall;
        nint stub = this.PlaceCode(StubBuilders.BuildBarrierSleepStub((ulong)this.spinCfg, (ulong)(this.gameBase + (nint)RvaSleepZeroFn), (ulong)waitConfig));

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

        nint stub1 = this.PlaceStub("NotifierLoop1", StubBuilders.BuildNotifierCompactStub((ulong)this.notifierCfg, true, (ulong)(this.gameBase + (nint)RvaNotifierLoop1End)), NotifierUnwind, loop1);
        nint stub2 = this.PlaceStub("NotifierLoop2", StubBuilders.BuildNotifierCompactStub((ulong)this.notifierCfg, false, (ulong)(this.gameBase + (nint)RvaNotifierLoop2End)), NotifierUnwind, loop2);
        // The insert exit replaces a tail jump (frame already popped): a leaf, which needs no entry.
        nint insertStub = this.PlaceCode(StubBuilders.BuildNotifierInsertExitStub((ulong)this.notifierCfg, (ulong)(this.gameBase + (nint)RvaLeaveCriticalSectionIat)));
        nint removeStub = this.PlaceStub("NotifierRemoveExit", StubBuilders.BuildNotifierRemoveExitStub((ulong)this.notifierCfg, (ulong)lockAddr, (ulong)(remove + 7)), NoUnwind, remove);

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

        var timing = Volatile.Read(ref notifierTiming);
        long start = timing == null ? 0 : Stopwatch.GetTimestamp();
        byte* head = *(byte**)(this.gameBase + (nint)RvaNotifierHead);
        ulong* first = (ulong*)this.activeLoop1Mem;
        ulong* second = (ulong*)this.activeLoop2Mem;
        var counts = pairedNotifier
            ? NotifierFilter.Paired((ulong)this.gameBase, head, first, second, MaxCompactNodes)
            : NotifierFilter.Legacy((ulong)this.gameBase, head, first, second, MaxCompactNodes);
        this.notifierCfg->TotalListCount = counts.Total;
        this.notifierCfg->ActiveLoop1Count = counts.First;
        this.notifierCfg->ActiveLoop2Count = counts.Second;
        this.notifierCfg->Dirty = 0;
        if (timing != null) timing.Record(Stopwatch.GetTimestamp() - start, counts.Total);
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

    private void InstallCbReuseHook()
    {
        nint fn = this.gameBase + (nint)RvaCbAcquire;
        if (!NativeMem.VerifyBytes(fn, SigCbAcquire))
        {
            this.log.Warning("[LithiumXIV] CbAcquire (0x021DA50) sig mismatch; skipped.");
            return;
        }

        this.cbCfg->Enabled = 1;
        this.cbCfg->Stats = 0;
        this.cbCfg->AllocHolderAddr = (ulong)(this.gameBase + (nint)RvaAllocHolder);
        this.cbCfg->ExpectedVtable = (ulong)(this.gameBase + (nint)RvaSmallAllocVtable);
        this.cbCfg->WrapperVtable = (ulong)(this.gameBase + (nint)RvaAllocWrapperVtable);
        this.cbCfg->WrapperInner = AllocWrapperInner;

        nint site = this.gameBase + (nint)RvaCbReuseSite;
        nint stub = this.PlaceStub("CbReuse",
            StubBuilders.BuildCbReuseStub((ulong)this.cbCfg, (ulong)(this.gameBase + (nint)RvaCbEpilog), (ulong)(this.gameBase + (nint)RvaCbCont)),
            GeneratedStubs.CbReuse_Unwind, site);
        int siteOff = (int)(RvaCbReuseSite - RvaCbAcquire);
        this.cbHookActive = this.ApplyJmpPatch("CbReuse", site, stub, SigCbAcquire[siteOff..]);
        if (this.cbHookActive) this.InstallCbCommitHook();
    }

    /// <summary>
    /// The submit thread frees every uploaded staging block in 0x232080, so Map usually finds none to reuse. Park
    /// them in a stash keyed by buffer instead. Blocks stay owned by the game's allocator and are freed when displaced;
    /// at most StashSlots blocks are held, and they stay held if the plugin unloads.
    /// </summary>
    private void InstallCbCommitHook()
    {
        nint fn = this.gameBase + (nint)RvaCbCommit;
        if (!NativeMem.VerifyBytes(fn, SigCbCommit))
        {
            this.log.Warning("[LithiumXIV] CbCommit (0x0232080) sig mismatch; stash skipped.");
            return;
        }

        this.stashTable = NativeMem.VirtualAlloc(0, (nuint)(CbReuseConfig.StashSlots * 16), NativeMem.MEM_COMMIT | NativeMem.MEM_RESERVE, NativeMem.PAGE_READWRITE);
        if (this.stashTable == 0) return;
        this.cbCfg->StashTable = (ulong)this.stashTable;
        this.cbCfg->StashEnabled = 1;

        nint site = this.gameBase + (nint)RvaCbCommitSite;
        nint stub = this.PlaceStub("CbCommit",
            StubBuilders.BuildCbCommitStub((ulong)this.cbCfg, (ulong)(this.gameBase + (nint)RvaCbCommitFree),
                (ulong)(this.gameBase + (nint)RvaCbCommitSkip), (ulong)(this.gameBase + (nint)RvaCbCommitBack)),
            GeneratedStubs.CbCommit_Unwind, site);
        int siteOff = (int)(RvaCbCommitSite - RvaCbCommit);
        this.cbCommitActive = this.ApplyJmpPatch("CbCommit", site, stub, SigCbCommit[siteOff..]);
        if (!this.cbCommitActive) this.cbCfg->StashEnabled = 0; // the table stays allocated: nothing was published yet, but keep it simple
    }

    /// <summary>TSC ticks per microsecond, measured against Stopwatch for ~20 ms; 0 when implausible.</summary>
    private double CalibrateTsc()
    {
        try
        {
            nint fn = this.PlaceCode(new byte[] { 0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0xC3 }); // rdtsc; shl rdx,32; or rax,rdx; ret
            var rdtsc = (delegate* unmanaged<ulong>)fn;
            double best = 0;
            for (int round = 0; round < 2; round++)
            {
                long s0 = Stopwatch.GetTimestamp();
                ulong t0 = rdtsc();
                long s1;
                do s1 = Stopwatch.GetTimestamp(); while (s1 - s0 < Stopwatch.Frequency / 50);
                ulong t1 = rdtsc();
                double us = (s1 - s0) * 1e6 / Stopwatch.Frequency;
                double perUs = (t1 - t0) / us;
                if (perUs > 100 && perUs < 10000) best = best == 0 ? perUs : Math.Min(best, perUs);
            }
            return best;
        }
        catch (Exception ex)
        {
            this.log.Warning(ex, "[LithiumXIV] TSC calibration failed; spin falls back to pause iterations.");
            return 0;
        }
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

        // No counter resets or mixed settings during a reported window.
        if (measuring != null && sub is "ways" or "cas" or "drain" or "spin" or "workers" or "wait" or "chain" or "all" or "single" or "pose" or "copy" or "gather" or "lod" or "cull" or "font" or "cb" or "notifier")
        {
            EndWindow();
            log.Information("[FoptBench] cancelled: plugin configuration changed");
        }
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
                    int requested = val switch { "off"=>0, "local"=>1, "bind"=>2, "on"=>3, _=>-1 };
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
                this.chatGui.Print($"[LithiumXIV {Version}] 已{(enableAll ? "全部开启" : "全部暂停")}。");
                this.PrintStatus();
                break;

            case "workers":
                if (!this.wakeHookActive) { this.chatGui.PrintError("Workers Hook 未激活。"); return; }
                if (val == "on") this.wakeCfg->Enabled = 1;
                else if (val == "off") this.wakeCfg->Enabled = 0;
                else if (int.TryParse(val, out int n) && n >= 1 && n <= 16) { this.wakeCfg->MaxActiveWorkers = n; this.wakeCfg->Enabled = 1; }
                else { this.chatGui.Print("用法: /fopt workers <1..16 | on | off>"); return; }
                this.wakeCfg->ChainWakes = 0;
                this.wakeCfg->TotalCalls = 0;
                this.wakeCfg->SetEventCalls = 0;
                this.PrintStatus();
                break;

            case "chain":
                if (!this.wakeHookActive) { this.chatGui.PrintError("Workers Hook 未激活。"); return; }
                if (!this.spinHookActive && (val is "on" or "dual")) { this.chatGui.PrintError("唤醒接力依赖 WorkerSpin Hook，未激活。"); return; }
                if (val == "on") this.wakeCfg->ChainEnabled = 1;
                else if (val == "dual") this.wakeCfg->ChainEnabled = 2;
                else if (val == "off") this.wakeCfg->ChainEnabled = 0;
                else { this.chatGui.Print("用法: /fopt chain <on | dual | off>"); return; }
                this.wakeCfg->TotalCalls = 0;
                this.wakeCfg->SetEventCalls = 0;
                this.wakeCfg->ChainWakes = 0;
                this.PrintStatus();
                break;

            case "spin":
                if (!this.spinHookActive) { this.chatGui.PrintError("WorkerSpin Hook 未激活。"); return; }
                string val2 = parts.Length > 2 ? parts[2] : "";
                if (val == "on") this.spinCfg->Enabled = 1;
                else if (val == "off") this.spinCfg->Enabled = 0;
                else if (val == "iter" && int.TryParse(val2, out int it) && it >= 0 && it <= 50000)
                {
                    this.spinCfg->SpinTicks = 0;
                    this.spinCfg->SpinIterations = it;
                    this.spinCfg->Enabled = it > 0 ? 1 : 0;
                }
                else if (int.TryParse(val, out int us) && us >= 0 && us <= 2000)
                {
                    if (this.tscPerMicro <= 0) { this.chatGui.PrintError("TSC 未校准，只能用 /fopt spin iter <次数>。"); return; }
                    this.spinCfg->SpinTicks = (ulong)Math.Max(1, us * this.tscPerMicro);
                    this.spinCfg->Enabled = us > 0 ? 1 : 0;
                }
                else { this.chatGui.Print("用法: /fopt spin <0..2000 微秒 | iter <次数> | on | off> (默认 25 微秒)"); return; }
                this.spinCfg->SpinSaves = 0;
                this.spinCfg->KernelSleeps = 0;
                this.wakeCfg->TotalCalls = 0;
                this.wakeCfg->SetEventCalls = 0;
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
                if (val == "on") this.cbCfg->Enabled = 1;
                else if (val == "off") this.cbCfg->Enabled = 0;
                else if (val == "stats") this.cbCfg->Stats = this.cbCfg->Stats == 0 ? 1 : 0;
                else if (val == "stash" && this.cbCommitActive && cbArg is "on" or "off") this.cbCfg->StashEnabled = cbArg == "on" ? 1 : 0;
                else if (val != "clear") { this.chatGui.Print("用法: /fopt cb <on | off | stats(切换统计) | stash on|off | clear>"); return; }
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
            far = behind = LodActive && enabled;
            if (gatherActive) Volatile.Write(ref *(int*)(crowd + 4), on * 2);
            if (!enabled) ResetLod();
        }
        if (this.singleActive) Volatile.Write(ref *this.single,on);
        if (this.poseActive) Volatile.Write(ref *this.pose,on);
        if (this.wakeHookActive) this.wakeCfg->Enabled = on;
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
            $"  1A. 线程池唤醒限流 (0x610B0): {(this.wakeHookActive ? (this.wakeCfg->Enabled != 0 ? $"开 (上限={this.wakeCfg->MaxActiveWorkers}, 接力={(this.wakeCfg->ChainEnabled == 2 ? "双路" : this.wakeCfg->ChainEnabled != 0 ? "单路" : "关")})" : "暂停") : "未激活")} | " +
            $"调用={this.wakeCfg->TotalCalls:N0}, 主线程SetEvent={avgWake:F2}次/批, 接力唤醒={avgChain:F2}次/批\n" +
            $"  1B. Worker短自旋 (0x60230): {(this.spinHookActive ? (this.spinCfg->Enabled != 0 ? $"开 ({spinMode})" : "暂停") : "未激活")} | " +
            $"免睡眠={this.spinCfg->SpinSaves:N0}/{spinTot:N0} ({spinRate:F1}%) | 栅栏释放={(this.barrierHookActive ? $"开, {this.spinCfg->BarrierCalls:N0}次" : "未激活")} | TSC={this.tscPerMicro:F0}/us\n" +
            $"  2. 渲染活跃紧凑数组 (0x2267E0): {(this.notifierHookActive ? (this.notifierCfg->Enabled != 0 ? "开" : "暂停") : "未激活")} notifier={NotifierMode} | " +
            $"Loop1={FormatNotifierCount(this.notifierCfg->ActiveLoop1Count, this.notifierCfg->TotalListCount)}, Loop2={FormatNotifierCount(this.notifierCfg->ActiveLoop2Count, this.notifierCfg->TotalListCount)} | 重建={rebuilds:N0}次{rebuildRate}\n" +
            $"  3. 字体哈希查找快路径 (0x6E8A60) {(this.fontHookActive ? fontMode : "未激活")} | " +
            $"命中={fontHits:N0}/{fontTot:N0} ({fontRate:F2}%)，其中桶内后续节点={this.fontCfg->ChainHits:N0} | " +
            $"回退={fontMisses:N0} | 32 位键命中={wideHits:N0}/{wideLookups:N0}\n" +
            $"  4. 绘制临时缓冲复用 (0x21DA50/0x232080): {(this.cbHookActive ? (this.cbCfg->Enabled != 0 ? $"开, {stashMode}, 四路={cbCfg->FourWay}" : "暂停") : "未激活")} | {cbStats}\n" +
            $"  栈展开信息: {this.unwindState}");
    }

    private static string FormatNotifierCount(int active, int total) => active < 0 ? "原版遍历" : $"{active:N0}/{total:N0}";

    private void SetNotifierEnabled(int enabled, bool paired = false)
    {
        nint lockAddr = this.gameBase + (nint)RvaNotifierLock;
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
            framework.Update-=UpdateLod;
            framework.Update-=UpdateBenchmark;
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
        this.spinCfg->Enabled = 0;
        this.spinCfg->ForceExitSpin = 1;
        this.fontCfg->Enabled = 0;
        this.cbCfg->Enabled = 0;
        this.cbCfg->StashEnabled = 0;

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
            this.unwind?.Unregister();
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
