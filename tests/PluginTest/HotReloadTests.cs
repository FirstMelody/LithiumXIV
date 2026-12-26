using System.Runtime.InteropServices;

namespace LithiumXIV;

public sealed unsafe partial class Plugin
{
    private static nint AllocateData(int bytes)
    {
        nint p = NativeMem.VirtualAlloc(0, (nuint)bytes, NativeMem.MEM_RESERVE | NativeMem.MEM_COMMIT, NativeMem.PAGE_READWRITE);
        return p != 0 ? p : throw new OutOfMemoryException();
    }

    // A real Windows wait. The return address stays inside the first code page
    // throughout all the reloads. SignalObjectAndWait removes timing guesses.
    private nint InstallWait(nint target)
    {
        byte[] code = [0x48, 0x83, 0xEC, 0x28, 0x48, 0xB8, .. BitConverter.GetBytes((long)target),
            0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3];
        nint stub = PlaceCode(code);
        if (unwind!.Add(stub, code.Length, [(4, 2, 4)], 0) != null || unwind.Register() != null)
            throw new InvalidOperationException("test unwind registration");
        stubPublished = true;
        cbCfg->AllocHolderAddr = (ulong)(gameBase + 0x40);
        if (stashTable == 0) stashTable = AllocateData(StashBytes);
        cbCfg->StashTable = (ulong)stashTable;
        RememberLayout("test");
        return stub;
    }

    private static void TestResidentReload()
    {
        nint image = AllocateData(4096);
        *(nint*)(image + 0x40) = image + 0x100;
        *(nint*)(image + 0x110) = image + 0x200;
        nint kernel = NativeLibrary.Load("kernel32.dll");
        nint wait = NativeLibrary.GetExport(kernel, "SignalObjectAndWait");
        using var started = new EventWaitHandle(false, EventResetMode.ManualReset);
        using var resume = new EventWaitHandle(false, EventResetMode.ManualReset);
        var first = new Plugin(image);
        nint entry = first.InstallWait(wait);
        nint page = first.stubPage, arena = (nint)first.crowd, stash = first.stashTable;
        *(long*)stash = 0x1234;
        *(long*)(stash + 8) = 0x5678;
        *(int*)(arena + 8) = 1; // outstanding gather
        first.cbCfg->SearchPeers = 1;
        first.epoch = 93;
        byte[] initial = CodeDigest(page);
        uint result = uint.MaxValue;
        var sleeper = new Thread(() =>
        {
            result = ((delegate* unmanaged<nint,nint,uint,int,uint>)entry)(
                started.SafeWaitHandle.DangerousGetHandle(), resume.SafeWaitHandle.DangerousGetHandle(), 30000, 0);
        });
        sleeper.Start();
        try
        {
            Check("worker really entered its wait", started.WaitOne(5000));
            first.notifierLock = 0x300;
            InitializeCriticalSection(image + first.notifierLock);
            nint a = first.activeLoop1Mem = AllocateData(4096), b = first.activeLoop2Mem = AllocateData(4096);
            first.notifierCfg->RebuildCallbackPtr = 1;
            first.Dispose();
            DeleteCriticalSection(image + first.notifierLock);
            Check("both notifier arrays and the callback detached",
                first.notifierCfg->RebuildCallbackPtr == 0 && !IsAllocation(a, 4096, NativeMem.PAGE_READWRITE) &&
                !IsAllocation(b, 4096, NativeMem.PAGE_READWRITE));

            *(nint*)(image + 0x110) = image + 0x220;
            var mismatch = new Plugin(image);
            Check("a changed allocator cannot inherit parked blocks", !mismatch.reused && mismatch.stashTable == 0);
            nint temp = mismatch.stashTable = AllocateData(StashBytes);
            mismatch.Dispose();
            Check("unpublished stash released", !IsAllocation(temp, StashBytes, NativeMem.PAGE_READWRITE));
            *(nint*)(image + 0x110) = image + 0x200;

            bool stable = true;
            for (int i = 0; i < 32; i++)
            {
                var p = new Plugin(image);
                stable &= p.reused && p.stubPage == page && (nint)p.crowd == arena && p.stashTable == stash &&
                    p.InstallWait(wait) == entry && p.unwind!.Handle == first.unwind!.Handle &&
                    CodeDigest(page).AsSpan().SequenceEqual(initial) && p.epoch == 93 + i &&
                    p.cbCfg->SearchPeers == 1 && *(int*)(arena + 8) == 1 &&
                    *(long*)stash == 0x1234 && *(long*)(stash + 8) == 0x5678;
                if (i == 0)
                {
                    var other = new Plugin(image);
                    Check("only one instance can claim a parked page", !other.reused);
                    other.Dispose();
                    bool different = false;
                    try { p.PlaceCode([0x90]); }
                    catch (InvalidOperationException) { different = true; }
                    Check("different code is refused without a write", different && CodeDigest(page).AsSpan().SequenceEqual(initial));
                }
                p.epoch++;
                p.Dispose();
            }
            Check("32 reloads reuse 220 KiB and one unwind table without clearing live data", stable);
            resume.Set();
            Check("original worker returns through the resident page", sleeper.Join(5000) && result == 0);
            *(byte*)(page + CodeEndOff - 1) ^= 1;
            var changed = new Plugin(image);
            Check("modified resident image cannot be claimed", !changed.reused);
            changed.Dispose();
        }
        finally
        {
            resume.Set();
            sleeper.Join();
            AppContext.SetData(ReloadSlot, null);
            first.unwind!.Unregister();
            foreach (nint block in new[] { page, arena, stash, image }) NativeMem.VirtualFree(block, 0, NativeMem.MEM_RELEASE);
            NativeLibrary.Free(kernel);
        }
    }
}
