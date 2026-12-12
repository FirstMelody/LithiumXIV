using System.Runtime.Intrinsics.X86;

namespace LithiumXIV;

public sealed unsafe partial class Plugin
{
    private Compatibility compat = Compatibility.Disabled("not checked");

    private bool MatchesImage(int rva, ReadOnlySpan<byte> expected)
    {
        if (rva < 0 || expected.Length > imageSize-rva) return false;
        nint address = gameBase + rva;
        int consumed = 0;
        while (consumed < expected.Length)
        {
            nint at = address+consumed;
            if (NativeMem.VirtualQuery(at, out var region, (nuint)sizeof(NativeMem.MEMORY_BASIC_INFORMATION)) == 0 ||
                region.AllocationBase != gameBase || region.State != NativeMem.MEM_COMMIT ||
                (region.Protect & 0x100) != 0 || (region.Protect & 0xFF) is not (2 or 4 or 8 or 32 or 64 or 128))
                return false;
            long remaining = (long)region.RegionSize - (at-region.BaseAddress);
            if (remaining <= 0) return false;
            int size = (int)Math.Min(remaining,expected.Length-consumed);
            if (!new ReadOnlySpan<byte>((void*)at,size).SequenceEqual(expected.Slice(consumed,size))) return false;
            consumed += size;
        }
        return true;
    }

    private void InspectClient(string path)
    {
        try
        {
            compat = Compatibility.Inspect(path,Avx.IsSupported,imageSize,MatchesImage,(ulong)gameBase);
        }
        catch (Exception e)
        {
            compat = Compatibility.Disabled(e.GetType().Name);
            log.Warning(e,"[LithiumXIV] Client preflight failed. Skipping all patches.");
        }
    }

    private bool Installed(string module) => module switch
    {
        "Workers" => wakeHookActive, "Barrier" => barrierHookActive, "WorkerSpin" => spinHookActive,
        "Notifier" => notifierHookActive, "FontMap" => fontHookActive,
        "CbReuse" => cbHookActive, "CbStash" => cbCommitActive,
        "Single" => singleActive, "Pose" => poseActive, "LOD" => LodActive, "Gather" => gatherActive,
        "LocalCopy" => (copyAvailable & 1) != 0, "BindCopy" => (copyAvailable & 2) != 0,
        _ => false
    };

    private string CompatibilityReport() => $"[LithiumXIV {Version}] {compat.Report(Installed)}";
}
