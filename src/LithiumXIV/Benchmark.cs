using System.Diagnostics;
using System.Runtime.InteropServices;
using Dalamud.Plugin.Services;

namespace LithiumXIV;

public sealed unsafe partial class Plugin
{
    private int* waitConfig;
    private Window? measuring;
    private Task<string>? report;
    private NotifierTiming? notifierTiming;

    // One owner per window. A callback already in progress may finish after
    // EndWindow. Never let its writes reach a later window or the report.
    private sealed class NotifierTiming
    {
        private int sequence;
        private long ticks, nodes, builds;

        public void Record(long elapsed, int count)
        {
            // Single writer under the existing game lock. No new lock taken.
            Interlocked.Increment(ref sequence);
            ticks += elapsed;
            nodes += count;
            builds++;
            Interlocked.Increment(ref sequence);
        }

        public void Snapshot(Window w)
        {
            int before = Volatile.Read(ref sequence);
            long t = ticks, n = nodes, b = builds;
            Thread.MemoryBarrier();
            if ((before & 1) != 0 || before != Volatile.Read(ref sequence))
            {
                w.NotifierBuilds = w.NotifierTicks = w.NotifierNodes = -1;
                return;
            }
            w.NotifierBuilds = b;
            w.NotifierTicks = t;
            w.NotifierNodes = n;
        }
    }

    [DllImport("kernel32.dll")]
    private static extern bool GetProcessTimes(nint process, out long created, out long exited, out long kernel, out long user);

    [DllImport("kernel32.dll")]
    private static extern bool GetThreadTimes(nint thread, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    private static long MainTicks() =>
        GetThreadTimes((nint)(-2), out _, out _, out long k, out long u) ? k + u : 0;

    private static long CpuTicks() =>
        GetProcessTimes((nint)(-1), out _, out _, out long k, out long u) ? k + u : 0;

    private sealed class Window(int seconds)
    {
        public readonly long Warm = Stopwatch.GetTimestamp() + Stopwatch.Frequency * 3 / 4;
        public readonly long Duration = Stopwatch.Frequency * seconds;
        public readonly long[] Ticks = new long[seconds * 1024 + 1];
        public int N;
        public long Cpu, Sleeps, Main, Bumps, Wakes, Relays;
        public uint Thread;
        public int Cas, Drain, Ways, Stats, ChainMode;
        public int Gather, Copy, CopyStats;
        public int Notifier;
        public long NotifierBuilds, NotifierTicks, NotifierNodes;
        public long LocalCalls, LocalBones, BindCalls, BindBones;
        public long Ordered, Sorted, Passes, Copies, SortTicks, Large, Commands;
        public double TicksPerMicro;
        public long Puts, Takes, Evicted, Fresh, Mismatch;
        public ulong Spin;
        public int SpinEnabled, SpinIterations;
        public long SpinSaves;
        public int Barriers, Pauses, Workers, Wait;
        public uint Zone;
    }

    private void EndWindow()
    {
        Interlocked.Exchange(ref notifierTiming, null);
        if (crowd != null) Volatile.Write(ref *(int*)(crowd+60),0);
        measuring = null;
    }

    private void StartBenchmark(string value)
    {
        if (value == "stop") { EndWindow(); report = null; return; }
        if (report != null || measuring != null) { chatGui.PrintError("测量进行中"); return; }
        if (!int.TryParse(value, out int sec) || sec is <2 or >30)
        { chatGui.Print("/fopt bench 2..30 | stop"); return; }
        if (!client.IsLoggedIn) { chatGui.PrintError("请在登录后测试"); return; }
        measuring = new Window(sec) { Zone = client.TerritoryType };
    }

    private void UpdateBenchmark(IFramework _)
    {
        if (Volatile.Read(ref measuring) == null && Volatile.Read(ref report) == null) return;
        lock (gate)
        {
            if (disposed) return;
            if (report is { IsCompleted: true } ready)
            {
                report = null;
                if (ready.IsCompletedSuccessfully)
                {
                    log.Information(ready.Result);
                    chatGui.Print(ready.Result);
                }
                else log.Warning($"[FoptBench] calculation failed {ready.Exception}");
            }
            var w = measuring;
            if (w == null) return;
            var now = Stopwatch.GetTimestamp();
            if (now < w.Warm) return;
            int workers = wakeCfg->Enabled != 0 ? wakeCfg->MaxActiveWorkers : 0;
            int gatherMode = crowd == null ? 0 : Volatile.Read(ref *(int*)(crowd+4));
            if (!client.IsLoggedIn || client.TerritoryType != w.Zone ||
                (w.N > 0 && (workers != w.Workers || *waitConfig != w.Wait || gatherMode != w.Gather ||
                CopyMode != w.Copy || CopyStats != w.CopyStats || NotifierMode != w.Notifier ||
                spinCfg->Enabled != w.SpinEnabled || spinCfg->SpinIterations != w.SpinIterations ||
                w.ChainMode != wakeCfg->ChainEnabled || w.Cas != dispatch[0] || w.Drain != dispatch[1] || w.Spin != spinCfg->SpinTicks || w.Ways != cbCfg->FourWay || w.Stats != cbCfg->Stats)))
            {
                EndWindow();
                log.Information("[FoptBench] cancelled: scene or settings changed");
                return;
            }
            if (w.N == 0)
            {
                w.Notifier = NotifierMode;
                if (w.Notifier != 0) Volatile.Write(ref notifierTiming, new NotifierTiming());
                w.Copy = CopyMode;
                w.CopyStats = CopyStats;
                if (w.CopyStats != 0)
                {
                    w.LocalCalls = CopyCount(64); w.LocalBones = CopyCount(72);
                    w.BindCalls = CopyCount(128); w.BindBones = CopyCount(136);
                }
                w.Gather = gatherMode;
                w.TicksPerMicro = tscPerMicro;
                if (gatherMode != 0)
                {
                    w.Ordered = *(long*)(crowd+64); w.Sorted = *(long*)(crowd+72);
                    w.Passes = *(long*)(crowd+80); w.Copies = *(long*)(crowd+88);
                    w.SortTicks = *(long*)(crowd+96); w.Large = *(long*)(crowd+104);
                    w.Commands = *(long*)(crowd+112);
                    if (tscPerMicro > 0) Volatile.Write(ref *(int*)(crowd+60),1);
                }
                w.Ways = cbCfg->FourWay; w.Stats = cbCfg->Stats;
                w.Puts = cbCfg->StashPuts; w.Takes = cbCfg->StashTakes; w.Evicted = cbCfg->StashEvicts;
                w.Fresh = cbCfg->NoOld; w.Mismatch = cbCfg->Misses + cbCfg->VtableMisses;
                w.Main = MainTicks(); w.Thread = GetCurrentThreadId();
                w.ChainMode = wakeCfg->ChainEnabled; w.Cas = dispatch[0]; w.Drain = dispatch[1]; w.Spin = spinCfg->SpinTicks;
                w.SpinEnabled = spinCfg->Enabled; w.SpinIterations = spinCfg->SpinIterations;
                w.SpinSaves = Volatile.Read(ref spinCfg->SpinSaves);
                w.Bumps = Volatile.Read(ref *(long*)(dispatch+2));
                w.Wakes = wakeCfg->SetEventCalls; w.Relays = wakeCfg->ChainWakes;
                w.Cpu = CpuTicks(); w.Workers = workers; w.Wait = *waitConfig;
                w.Barriers = spinCfg->BarrierCalls; w.Pauses = waitConfig[1];
                w.Sleeps = Volatile.Read(ref spinCfg->KernelSleeps);
            }
            w.Ticks[w.N++] = now;
            if (now - w.Ticks[0] < w.Duration && w.N < w.Ticks.Length) return;
            var notifier = Volatile.Read(ref notifierTiming);
            EndWindow();
            notifier?.Snapshot(w);
            var main = MainTicks();
            if (w.CopyStats != 0)
            {
                w.LocalCalls = CopyCount(64)-w.LocalCalls; w.LocalBones = CopyCount(72)-w.LocalBones;
                w.BindCalls = CopyCount(128)-w.BindCalls; w.BindBones = CopyCount(136)-w.BindBones;
            }
            if (gatherMode != 0)
            {
                w.Ordered = *(long*)(crowd+64)-w.Ordered; w.Sorted = *(long*)(crowd+72)-w.Sorted;
                w.Passes = *(long*)(crowd+80)-w.Passes; w.Copies = *(long*)(crowd+88)-w.Copies;
                w.SortTicks = *(long*)(crowd+96)-w.SortTicks; w.Large = *(long*)(crowd+104)-w.Large;
                w.Commands = *(long*)(crowd+112)-w.Commands;
            }
            w.Puts = cbCfg->StashPuts - w.Puts; w.Takes = cbCfg->StashTakes - w.Takes;
            w.Evicted = cbCfg->StashEvicts - w.Evicted; w.Fresh = cbCfg->NoOld - w.Fresh;
            w.Mismatch = cbCfg->Misses + cbCfg->VtableMisses - w.Mismatch;
            w.Main = w.Thread == GetCurrentThreadId() && w.Main > 0 && main >= w.Main ? main-w.Main : -1;
            w.Bumps = Volatile.Read(ref *(long*)(dispatch+2))-w.Bumps;
            w.Wakes = wakeCfg->SetEventCalls-w.Wakes; w.Relays = wakeCfg->ChainWakes-w.Relays;
            var cpu = CpuTicks();
            w.Cpu = cpu > 0 && w.Cpu > 0 ? cpu - w.Cpu : -1;
            w.Barriers = unchecked(spinCfg->BarrierCalls - w.Barriers);
            w.Pauses = unchecked(waitConfig[1] - w.Pauses);
            w.Sleeps = Volatile.Read(ref spinCfg->KernelSleeps) - w.Sleeps;
            w.SpinSaves = Volatile.Read(ref spinCfg->SpinSaves) - w.SpinSaves;
            // Exclusive ownership transfers to a pool thread. No game objects,
            // service calls, client pointers or plugin instance in the closure.
            report = Task.Run(() => FormatReport(w));
        }
    }

    private static string FormatReport(Window w)
    {
        int n = w.N - 1;
        var s = FrameStats.Compute(w.Ticks, w.N, Stopwatch.Frequency);
        var spinUs = FrameStats.SpinMicros(w.SpinEnabled, w.Spin, w.TicksPerMicro);
        return FormattableString.Invariant($"[FoptBench] workers={w.Workers} wait={w.Wait} frames={n} fps={s.Fps:F2} p95={s.P95:F2} p99={s.P99:F2} max={s.Max:F2} cpuMs={(w.Cpu<0?-1:w.Cpu/10000d/n):F2} yield={w.Barriers/(double)n:F2} pause={w.Pauses/(double)n:F2} sleep={w.Sleeps/(double)n:F2} mainMs={(w.Main<0?-1:w.Main/10000d/n):F2} mode={w.Cas}{w.Drain} cas={w.Bumps/(double)n:F2} wake={w.Wakes/(double)n:F2} relay={w.Relays/(double)n:F2} ways={w.Ways} stats={w.Stats} put={w.Puts} take={w.Takes} evict={w.Evicted} fresh={w.Fresh} mismatch={w.Mismatch}") +
            FormattableString.Invariant($" gather={w.Gather} large={w.Large} cmds={w.Commands} ordered={w.Ordered} sorted={w.Sorted} passes={w.Passes} copies={w.Copies} sortUs={(w.Large>0 && w.TicksPerMicro>0 ? w.SortTicks/w.TicksPerMicro/n : -1):F3}") +
            FormattableString.Invariant($" copy={w.Copy} copyStats={w.CopyStats} localCalls={w.LocalCalls} localBones={w.LocalBones} bindCalls={w.BindCalls} bindBones={w.BindBones}") +
            FormattableString.Invariant($" notifier={w.Notifier} rebuilds={w.NotifierBuilds} nodes={w.NotifierNodes} rebuildUs={(w.NotifierBuilds > 0 ? w.NotifierTicks * 1e6 / Stopwatch.Frequency / n : -1):F3} spinUs={spinUs} spinIter={(w.SpinEnabled!=0 && w.Spin==0 ? w.SpinIterations : 0)} spinSaves={w.SpinSaves/(double)n:F2} over60={s.Over60} over50={s.Over50} nodeNs={(w.NotifierNodes > 0 ? w.NotifierTicks * 1e9 / Stopwatch.Frequency / w.NotifierNodes : -1):F3} chainMode={w.ChainMode}");
    }
}
