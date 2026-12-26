using System.Runtime.InteropServices;
using LithiumXIV;

internal static unsafe partial class Program
{
    private static void TestWideRedirect()
    {
        nint helper = PlaceStub("Exchange16", GeneratedStubs.Exchange16);
        nint address = G + 0x800;
        var surrounding = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        NativeMem.CopyToExec(address, surrounding);
        byte[] original = surrounding[5..10];
        byte[] branch = NativeMem.MakeJmpRel32(address + 5, helper, out _);
        Check("263 wide redirect requires explicit helper",
            !NativeMem.TryAtomicPatch(address + 5, branch, original, out _));
        Check("263 reject crossing 16-byte boundary and wrong expected bytes",
            !NativeMem.TryAtomicPatch(address + 13, branch, surrounding[13..18], out _, helper) &&
            !NativeMem.TryAtomicPatch(address + 5, branch, new byte[5], out _, helper) &&
            NativeMem.VerifyBytes(address, surrounding));
        var redirected = surrounding.ToArray();
        branch.CopyTo(redirected, 5);
        Check("263 wide redirect preserves neighboring bytes",
            NativeMem.TryAtomicPatch(address + 5, branch, original, out var old, helper) &&
            old.SequenceEqual(original) && NativeMem.VerifyBytes(address, redirected));
        Check("263 refuse a stale restoration, restore the matching redirect",
            !NativeMem.TryAtomicPatch(address + 5, original, original, out _, helper) &&
            NativeMem.TryAtomicPatch(address + 5, original, branch, out _, helper) &&
            NativeMem.VerifyBytes(address, surrounding));
    }

    private static readonly ManualResetEventSlim ReleaseRelay = new(false);
    private static int relayTimeouts;

    [UnmanagedCallersOnly]
    private static uint DelayedWait(nint handle, uint timeout)
    {
        uint result = WaitForSingleObject(handle, 5000);
        if (result != 0 || !ReleaseRelay.Wait(5000)) Interlocked.Increment(ref relayTimeouts);
        return result;
    }

    // Force a second dispatch before the directly signalled workers can relay the first one.
    // Reuse the installed test stubs and real auto-reset events from TestWakeChain.
    private static void TestOverlappingBatches(int direct, nint target, nint queue, nint[] workers, nint[] events)
    {
        var wake = (WakeWorkersConfig*)page;
        var spin = (WorkerSpinConfig*)(page + 0x40);
        nint wait = *(nint*)(G + 0x100);
        *(nint*)(G + 0x100) = (nint)(delegate* unmanaged<nint,uint,uint>)&DelayedWait;
        try
        {
            foreach (var (batches, cap, enabled) in new[] { (2,6,true), (8,6,true), (1,3,true), (1,6,false) })
            {
                ReleaseRelay.Reset();
                wake->Enabled = 1;
                wake->MaxActiveWorkers = 6;
                wake->ChainEnabled = direct;
                wake->ChainPending = 0;
                wake->ChainWakes = wake->SetEventCalls = spin->KernelSleeps = 0;
                var threads = new List<Thread>();
                try
                {
                    for (int i = 0; i < workers.Length; i++)
                    {
                        nint worker = workers[i];
                        *(byte*)(worker + 0x35) = (byte)(i == 1 ? 1 : 0);
                        *(int*)(worker + 0x38) = 1;
                        var thread = new Thread(() => ((delegate* unmanaged<nint, nint, nint>)(G + 0x1000))(worker, 0))
                            { IsBackground = true };
                        thread.Start();
                        threads.Add(thread);
                    }
                    if (!SpinWait.SpinUntil(() => Volatile.Read(ref spin->KernelSleeps) == workers.Length, 3000))
                        throw new TimeoutException("Workers did not park");
                    for (int i = 0; i < batches; i++) ((delegate* unmanaged<nint, void>)target)(queue);
                    int demand = wake->ChainPending;
                    wake->MaxActiveWorkers = cap;
                    if (!enabled) wake->Enabled = 0;
                    ReleaseRelay.Set();
                    int expected = enabled ? cap : direct;
                    var selected = workers.Where(w => *(byte*)(w + 0x35) == 0).Take(expected).ToArray();
                    bool done = SpinWait.SpinUntil(() => threads.Count(t => !t.IsAlive) >= expected, 3000);
                    // All intended workers have returned, so no more relay work should be possible.
                    Check($"263 relay direct={direct} batches={batches} cap={cap} enabled={enabled}",
                        done && demand <= 6 - direct && (wake->ChainPending == 0 || !enabled) &&
                        wake->ChainWakes + wake->SetEventCalls == expected &&
                        workers.All(w => (*(int*)(w + 0x38) > 0) == selected.Contains(w)));
                }
                finally
                {
                    wake->ChainEnabled = 0;
                    ReleaseRelay.Set();
                    foreach (nint ev in events) SetEvent(ev);
                    foreach (var thread in threads)
                        if (!thread.Join(3000)) throw new TimeoutException("Worker did not leave the test stub");
                    foreach (nint ev in events) WaitForSingleObject(ev, 0);
                }
            }
            Check("263 all controlled waits completed", relayTimeouts == 0);
        }
        finally
        {
            *(nint*)(G + 0x100) = wait;
            wake->ChainPending = 0;
        }
    }
}
