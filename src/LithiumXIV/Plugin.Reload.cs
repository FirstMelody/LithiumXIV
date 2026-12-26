using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
// AppContext outlives Dalamud's collectible plugin contexts. Only store BCL values
// here. A plugin-defined record, delegate or Type would pin the old assembly.
using Resident = (nint Image, int Size, string Layout, nint Page, nint Arena, nint Stash,
    nint Allocator, int Epoch, nint Registration, int Entries, byte[] Digest);

namespace LithiumXIV;

public sealed unsafe partial class Plugin
{
    // Never recycle code across builds. A worker can still be inside the old
    // WaitForSingleObject call even after every jump has been removed.
    private static readonly string ReloadSlot = $"LithiumXIV.Native.{typeof(Plugin).Module.ModuleVersionId:N}";
    private const int StashBytes = CbReuseConfig.StashSlots * 16;
    private Resident? resident;
    private bool reused;

    private static bool IsAllocation(nint address, int size, uint protection) =>
        address != 0 && NativeMem.VirtualQuery(address, out var m, (nuint)sizeof(NativeMem.MEMORY_BASIC_INFORMATION)) != 0 &&
        m.BaseAddress == address && m.AllocationBase == address && m.RegionSize == (nuint)size &&
        m.State == NativeMem.MEM_COMMIT && m.Type == 0x20000 && m.Protect == protection;

    [DllImport("kernel32.dll")]
    private static extern bool ReadProcessMemory(nint process, nint address, out nint value, nuint size, out nuint read);

    // Same global holder and allocator as cbreuse.s. A missing or replaced
    // allocator disqualifies the entire set, including its parked blocks.
    private static nint CurrentAllocator(nint holderAddress)
    {
        static nint Read(nint at) => at != 0 && ReadProcessMemory(-1, at, out var p, (nuint)sizeof(nint), out var read)
            && read == (nuint)sizeof(nint) ? p : 0;
        nint holder = Read(holderAddress);
        return holder == 0 ? 0 : Read(holder + 0x10);
    }

    private static byte[] CodeDigest(nint page) => SHA256.HashData(
        new ReadOnlySpan<byte>((void*)(page + CodeStartOff), StubPageSize - CodeStartOff));

    private void TryReuse(string layout, nint holderAddress)
    {
        if (AppContext.GetData(ReloadSlot) is not object?[] { Length: 1 } slot ||
            Volatile.Read(ref slot[0]) is not object value || value is not Resident r ||
            r.Image != gameBase || r.Size != imageSize || r.Layout != layout ||
            (r.Stash != 0 && (r.Allocator == 0 || r.Allocator != CurrentAllocator(holderAddress))) ||
            !ReferenceEquals(Interlocked.CompareExchange(ref slot[0], null, value), value)) return;

        if (!IsAllocation(r.Page, StubPageSize, NativeMem.PAGE_EXECUTE_READWRITE) ||
            !IsAllocation(r.Arena, ArenaBytes, NativeMem.PAGE_READWRITE) ||
            (r.Stash != 0 && !IsAllocation(r.Stash, StashBytes, NativeMem.PAGE_READWRITE)) ||
            !CodeDigest(r.Page).AsSpan().SequenceEqual(r.Digest)) return;

        // Never memset a live page. Keep the gather lock, the stash lookup width
        // and monotonically advancing selection tags. All controls were disabled
        // on detach. Normal installation rebinds the notifier under its lock.
        reused = stubPublished = true;
        stubPage = r.Page;
        crowd = (byte*)r.Arena;
        stashTable = r.Stash;
        epoch = r.Epoch;
        unwind = new UnwindRegistrar(stubPage, StubPageSize, CodeEndOff, r.Registration, r.Entries);
    }

    private void RememberLayout(string layout)
    {
        if (!stubPublished || crowd == null || unwind == null || unwind.Handle == 0) return;
        nint allocator = stashTable == 0 ? 0 : CurrentAllocator((nint)cbCfg->AllocHolderAddr);
        if (stashTable != 0 && allocator == 0) return;
        resident = (gameBase, imageSize, layout, stubPage, (nint)crowd, stashTable, allocator,
            epoch, unwind.Handle, unwind.Count, CodeDigest(stubPage));
    }

    private void ParkForReload()
    {
        if (resident is not { } r || patches.Count != 0 || activeLoop1Mem != 0 || activeLoop2Mem != 0 ||
            notifierCfg->RebuildCallbackPtr != 0 || notifierCfg->Walking != 0 ||
            (r.Stash != 0 && r.Allocator != CurrentAllocator((nint)cbCfg->AllocHolderAddr))) return;
        r.Epoch = epoch;
        resident = null;
        // One atomic claim, even if a second plugin context is attempting to load.
        AppContext.SetData(ReloadSlot, new object?[] { r });
    }
}
