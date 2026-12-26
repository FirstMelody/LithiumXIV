using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;

namespace LithiumXIV;

public sealed unsafe partial class Plugin
{
    [DllImport("kernel32.dll")] private static extern bool RtlAddFunctionTable(nint table, uint count, ulong image);
    [DllImport("kernel32.dll")] private static extern bool RtlDeleteFunctionTable(nint table);

    // Exercise the complete installation and rollback with a writable private
    // image. No game function or import runs. Only the plugin's clock reader
    // and atomic exchange helper can execute during this test.
    private static void TestClientInstall()
    {
        string? exe = Environment.GetEnvironmentVariable("FOPT_GAME_EXE");
        if (string.IsNullOrWhiteSpace(exe)) return;
        using var pe = new PEReader(File.OpenRead(exe));
        var header = pe.PEHeaders.PEHeader!;
        int size = header.SizeOfImage;
        nint image = AllocateData(size), holder = AllocateData(4096);
        var dir = header.ExceptionTableDirectory;
        nint table = image + dir.RelativeVirtualAddress, gameLock = 0;
        bool registered = false;
        Plugin? original = null;
        try
        {
            pe.GetEntireImage().AsSpan()[..header.SizeOfHeaders].CopyTo(new Span<byte>((void*)image, header.SizeOfHeaders));
            *(nint*)(image + pe.PEHeaders.PEHeaderStartOffset + 24) = image;
            foreach (var section in pe.PEHeaders.SectionHeaders)
                pe.GetSectionData(section.VirtualAddress).AsSpan().CopyTo(new Span<byte>((void*)(image + section.VirtualAddress), section.VirtualSize));
            registered = RtlAddFunctionTable(table, (uint)dir.Size / 12, (ulong)image);
            if (!registered) throw new InvalidOperationException("client unwind metadata");
            for (int round = 0; round < 3; round++)
            {
                using var p = new Plugin(image, size);
                p.InspectClient(exe);
                if (p.compat.LayoutResolver is not { } layout || !Compatibility.Modules.All(p.compat.Allowed))
                    throw new InvalidOperationException(p.compat.Report());
                if (round == 0)
                {
                    original = p;
                    gameLock = image + layout.Notifier!["Lock"];
                    InitializeCriticalSection(gameLock);
                    *(nint*)(image + layout.Buffers!["Holder"]) = holder;
                    *(nint*)(holder + 0x10) = holder + 0x80;
                }
                p.InstallAllPatches(layout);
                if (!Compatibility.Modules.All(p.Installed))
                    throw new InvalidOperationException(p.CompatibilityReport() + " " + p.log.last);
                Check($"full private install {round} matches every module and its unwind table",
                    p.unwind!.Handle != 0 && p.resident.HasValue && p.reused == (round != 0) &&
                    p.stubPage == original!.stubPage && p.crowd == original.crowd && p.stashTable == original.stashTable &&
                    p.unwind.Handle == original.unwind!.Handle && p.notifierCfg->RebuildCallbackPtr != 0 &&
                    p.notifierCfg->Dirty != 0 && p.patches.Count > 0);
                var changes = p.patches.ToArray();
                p.Dispose();
                Check($"full private rollback {round} detaches and restores every original site",
                    p.patches.Count == 0 && p.notifierCfg->RebuildCallbackPtr == 0 &&
                    p.activeLoop1Mem == 0 && p.activeLoop2Mem == 0 && changes.All(x => NativeMem.VerifyBytes(x.Addr, x.Orig)));
            }
        }
        finally
        {
            AppContext.SetData(ReloadSlot, null);
            if (gameLock != 0) DeleteCriticalSection(gameLock);
            if (registered) RtlDeleteFunctionTable(table);
            if (original != null)
            {
                original.unwind?.Unregister();
                foreach (nint block in new[] { original.stubPage, (nint)original.crowd, original.stashTable })
                    if (block != 0) NativeMem.VirtualFree(block, 0, NativeMem.MEM_RELEASE);
            }
            NativeMem.VirtualFree(holder, 0, NativeMem.MEM_RELEASE);
            NativeMem.VirtualFree(image, 0, NativeMem.MEM_RELEASE);
        }
    }
}
