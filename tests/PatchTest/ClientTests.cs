using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using LithiumXIV;
using P = LithiumXIV.ClientPatterns;

internal static unsafe partial class Program
{
    // Run before any native setup. Suitable for checking an archived client without executing it.
    private static int InspectClient(string path)
    {
        using var file = File.OpenRead(path);
        using var pe = new PEReader(file);
        Console.WriteLine($"PE {pe.PEHeaders.CoffHeader.TimeDateStamp:X8} size=0x{pe.PEHeaders.PEHeader?.SizeOfImage:X}");
        var skipped = new List<string>();
        var layout = new ClientResolver(pe, skipped.Add);
        foreach (var group in new[] { layout.Workers, layout.Notifier, layout.Font, layout.Buffers, layout.Single,
                     layout.Pose, layout.LocalCopy, layout.BindCopy, layout.Animation, layout.Gather })
        {
            if (group != null)
                Console.WriteLine(string.Join(" ", group.Blocks.Select(b => $"{b.Key.Name}=0x{b.Value.Rva:X}")));
        }
        foreach (var warning in skipped) Console.WriteLine(warning);
        return skipped.Count == 0 ? 0 : 1;
    }

    private static void TestPatterns()
    {
        byte[] body = [0x90, 0xE8, 0, 0, 0, 0, 0xC3];
        var pattern = new Pattern("test", body.Length, 1, "E8", Convert.ToHexString(SHA256.HashData(body)),
            new Operand(2, Target.Code, "callee"));
        byte[] moved = [0xCC, .. body, 0xCC];
        BitConverter.GetBytes(-7).CopyTo(moved, 3);
        var block = pattern.Find(moved, 0x2000);
        Check("resolver: relocation, signed rel32 and exact patch bytes",
            block.Rva == 0x2001 && block.Relative(2) == 0x2000 && block.Bytes[2] == 0xF9);
        bool Reject(Action action)
        {
            try { action(); return false; }
            catch (InvalidDataException) { return true; }
        }
        Check("resolver: duplicate", Reject(() => pattern.Find([.. body, .. moved], 0x1000)));
        Check("resolver: truncated", Reject(() => pattern.Find(moved[..^2], 0x1000)));
        Check("resolver: invalid callee", Reject(() => pattern.Find(moved, 0x1000, 0x1002)));
        moved[^2] ^= 1;
        Check("resolver: changed opcode outside anchor", Reject(() => pattern.Find(moved, 0x1000)));
        var group = new ClientGroup();
        group.Bind("head", 100);
        Check("resolver: conflicting targets", Reject(() => group.Bind("head", 101)));
    }

    private static ClientResolver VerifyClient(PEReader pe)
    {
        var warnings = new List<string>();
        var layout = new ClientResolver(pe, warnings.Add);
        if (warnings.Count != 0) throw new InvalidDataException(string.Join("; ", warnings));

        var w = layout.Workers!;
        var n = layout.Notifier!;
        TestClientNotifierRemoval(n[P.Remove]);
        var b = layout.Buffers!;
        var a = layout.Animation!;
        var sites = new[] { w["Wake"], w["Worker"], w["Barrier"] + 0x29, n["Insert"] + 0x50, n["Remove"] + 0x62,
            n["Loop1"], n["Loop2"], layout.Font!["Font"], b["Acquire"] + 0x5A, b["Commit"] + 0x70,
            layout.Single!["Single"] + 0x0B, layout.Pose!["Pose"] + 0x20, layout.LocalCopy!["LocalCopy"] + 0x19,
            layout.BindCopy!["BindCopy"] + 0x18, a["Finish"], a["Sample"] + 0xB1, layout.Gather!["Gather"] + Compatibility.GatherOffset };
        Check("client: distinct atomic patch sites", sites.Distinct().Count() == sites.Length &&
            sites.All(site => site == layout.Single["Single"] + 0x0B
                ? (site & 15) + 5 <= 16 : (site & 7) + (site == w["Barrier"] + 0x29 ? 4 : 5) <= 8));
        foreach (int site in sites)
        {
            bool displacement = site == w["Barrier"] + 0x29;
            int start = displacement ? site - 1 : site;
            var code = pe.GetSectionData(start).GetContent(0,15).ToArray();
            var decoder = Iced.Intel.Decoder.Create(64,code);
            decoder.Decode(out var first);
            Check($"client: redirect within one instruction at {site:X}",
                !first.IsInvalid && first.Length >= 5 && (!displacement || code[0] == 0xE8));
        }
        Check("client: animation references", a["BindCopy"] == layout.BindCopy["BindCopy"] &&
            a[P.Sample].Relative(0xB2) == a[P.Clock].Rva);
        Console.WriteLine($"PE {pe.PEHeaders.CoffHeader.TimeDateStamp:X8}: " + string.Join(" ", sites.Select(s => $"{s:X}")));

        // No writes to the PE. Simulate a conflict at the second notifier loop.
        var copy = pe.GetEntireImage().GetContent().ToArray();
        var conflict = Compatibility.Inspect(copy, true, live: (rva, _) => rva != n["Loop2"]);
        Check("client: live mismatch isolates the group", !conflict.Allowed("Notifier") && conflict.Allowed("Workers") &&
            conflict.Allowed("LOD") && Compatibility.Modules.Count(m => !conflict.Allowed(m)) == 1);

        // The normalized hashes still match all three edits. Check that reference validation
        // independently rejects the wrong import, an invalid data target and a changed callee.
        var text = pe.PEHeaders.SectionHeaders.Single(s => s.Name == ".text");
        void ChangeTarget(Block block, int offset, int target)
        {
            int rva = block.Rva + offset;
            BitConverter.GetBytes(target - rva - 4).CopyTo(copy, text.PointerToRawData + rva - text.VirtualAddress);
        }
        ChangeTarget(w[P.Wake], 0x50, w["WaitForSingleObject"]);
        ChangeTarget(n[P.Loop1], 3, w["Wake"]);
        ChangeTarget(a[P.Sample], 0xA1, a["Finish"]);
        ChangeTarget(a[P.Sample], 0xB2, a["Finish"]);
        using var edited = new PEReader(new MemoryStream(copy));
        warnings.Clear();
        var rejected = new ClientResolver(edited, warnings.Add);
        Check("client: wrong KERNEL32 import", rejected.Workers == null);
        Check("client: data reference into code", rejected.Notifier == null);
        Check("client: wrong clock target", rejected.Animation == null);
        Check("client: unrelated signatures preserved", warnings.Count == 3 && rejected.Font != null && rejected.Gather != null);
        return layout;
    }

    // Exercise the client's actual branches into Remove+0x62. The copy uses
    // private nodes and a fake lock whose leave routine returns its argument.
    private static void TestClientNotifierRemoval(Block remove)
    {
        nint entry = G + 0x3300, head = G + 0x3400, mutex = G + 0x3418;
        PutG(0x3450, [0xC3]);                         // enter
        PutG(0x3460, Hex("48 89 C8 C3"));             // leave: mov rax,rcx; ret
        *(nint*)(G + 0x3470) = G + 0x3450;
        *(nint*)(G + 0x3478) = G + 0x3460;
        var code = remove.Bytes.ToArray();
        foreach (var operand in P.Remove.Operands)
        {
            nint target = operand.Name switch
            {
                "Lock" => mutex, "Head" => head,
                "EnterCriticalSection" => G + 0x3470, "LeaveCriticalSection" => G + 0x3478,
                _ => throw new InvalidDataException(operand.Name)
            };
            BitConverter.GetBytes(checked((int)(target - entry - operand.Offset - 4))).CopyTo(code, operand.Offset);
        }
        NotifierCompactConfig config = default;
        const int exit = 0x62;
        nint marker = PlaceStub("ClientRemoveExit", StubBuilders.BuildNotifierRemoveExitStub(
            (ulong)&config, (ulong)mutex, (ulong)(entry + exit + 7)));
        NativeMem.MakeJmpRel32(entry + exit, marker, out bool inRange).CopyTo(code, exit);
        if (!inRange) throw new InvalidOperationException("remove stub out of range");
        NativeMem.CopyToExec(entry, code);
        var unlink = (delegate* unmanaged<nint, nint>)entry;
        nint first = G + 0x3500, middle = G + 0x3540, last = G + 0x3580, idle = G + 0x35C0;
        *(nint*)head = first;
        *(nint*)(first + 16) = middle; *(nint*)(middle + 8) = first;
        *(nint*)(middle + 16) = last; *(nint*)(last + 8) = middle;
        Check("client: detached removal on nonempty list", unlink(idle) == mutex &&
            config.Dirty == 0 && *(nint*)head == first);
        Check("client: unlink middle", unlink(middle) == mutex && config.Dirty == 1 &&
            *(nint*)(first + 16) == last && *(nint*)(last + 8) == first);
        config.Dirty = 0;
        Check("client: repeated removal", unlink(middle) == mutex && config.Dirty == 0);
        Check("client: unlink tail", unlink(last) == mutex && config.Dirty == 1 && *(nint*)(first + 16) == 0);
        config.Dirty = 0;
        *(nint*)(first + 16) = last; *(nint*)(last + 8) = first;
        Check("client: unlink head", unlink(first) == mutex && config.Dirty == 1 &&
            *(nint*)head == last && *(nint*)(last + 8) == 0);
        config.Dirty = 0;
        Check("client: unlink only node", unlink(last) == mutex && config.Dirty == 1 && *(nint*)head == 0);
        config.Dirty = 0;
        Check("client: detached removal on empty list", unlink(last) == mutex && config.Dirty == 0);
    }
}
