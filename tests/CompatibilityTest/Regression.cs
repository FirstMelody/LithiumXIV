using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using LithiumXIV;

internal static class Regression
{
    private static int passed;
    private static void Check(string name, bool ok)
    {
        if (!ok) throw new InvalidOperationException(name);
        Console.WriteLine("[PASS] " + name);
        passed++;
    }

    public static int Run(string? path)
    {
        // Synthetic fixtures do not contain client code.
        byte[] body = Enumerable.Range(1,48).Select(i => (byte)i).ToArray();
        var leaf = new Compatibility.Leaf("fixture",0x1010,body.Length,8,
            Convert.ToHexString(body[..8]),Convert.ToHexString(SHA256.HashData(body)));
        byte[] text = Enumerable.Repeat((byte)0xCC,256).ToArray();
        byte[] table = new byte[12];
        BinaryPrimitives.WriteInt32LittleEndian(table.AsSpan(4),0x1000);
        Compatibility.Site? Find() => Compatibility.Locate(leaf,text,0x1000,table).Site;
        Check("no match",Find()==null);
        body.CopyTo(text,16);
        Check("original",Find()?.Address==0x1018);
        body.CopyTo(text,128);
        Check("ambiguous even at original address",Find()==null);
        text[32] ^= 1;
        Check("unique moved body",Find()?.Address==0x1088);
        text[170] ^= 1;
        Check("changed tail",Find()==null);
        text[170] ^= 1;
        text[127] = 0;
        Check("changed boundary",Find()==null);
        text[127] = 0xCC;
        BinaryPrimitives.WriteInt32LittleEndian(table.AsSpan(4),0x1081);
        Check("unwind overlap",Find()==null);
        Check("short input",Compatibility.Locate(leaf,body[..7],0x1000,[]).Site==null);
        text.AsSpan().Fill(0xCC);
        body.CopyTo(text,17);
        Check("misalignment",Compatibility.Locate(leaf,text,0x1000,[]).Site==null);
        var blocked = Compatibility.Disabled("test");
        Check("empty plan", !blocked.Any && Compatibility.Modules.All(m=>!blocked.Allowed(m)));
        Check("unlisted site",!blocked.Authorize("unknown",0,[],(_,_)=>throw new Exception()));
        Check("disabled report",blocked.Report().Contains("SKIP test"));
        try { Check("invalid image",!Compatibility.Inspect(new byte[1024],true).Any); }
        catch (BadImageFormatException) { Check("invalid PE rejected",true); }
        if (string.IsNullOrWhiteSpace(path)) Console.WriteLine("[SKIP] Set FOPT_GAME_EXE for baseline image tests.");
        else Client(File.ReadAllBytes(path));
        Console.WriteLine($"PASS {passed} compatibility tests");
        return 0;
    }

    private static void Client(byte[] file)
    {
        var pe = new PEHeaders(new MemoryStream(file,false));
        int Offset(int rva)
        {
            if (rva == 0) return 0;
            var s = pe.SectionHeaders.Single(s=>rva>=s.VirtualAddress && rva<s.VirtualAddress+s.VirtualSize);
            return rva-s.VirtualAddress+s.PointerToRawData;
        }
        // Mirror the loader: a relocated image carries its actual base in the mapped ImageBase field.
        // The file array stays the live image, so the mutation tests below still reach it.
        const ulong LoadedBase = 0x7FF79B170000;
        bool Live(int rva, ReadOnlySpan<byte> expected)
        {
            var actual = file.AsSpan(Offset(rva),expected.Length).ToArray();
            int field = pe.PEHeaderStartOffset+24;
            if (rva == 0 && field+8 <= actual.Length) BinaryPrimitives.WriteUInt64LittleEndian(actual.AsSpan(field),LoadedBase);
            return actual.AsSpan().SequenceEqual(expected);
        }
        Compatibility Plan(int conflict = -1, ulong loadedBase = LoadedBase) => Compatibility.Inspect(file,true,pe.PEHeader!.SizeOfImage,
            (rva,bytes) => conflict != rva && Live(rva,bytes),loadedBase);
        var baseline = Plan();
        Check("reviewed client",Compatibility.Modules.Length==13 && Compatibility.Modules.All(baseline.Allowed));
        // Mirror the installer's offsets independently of the CN reference ranges.
        var layout = baseline.LayoutResolver!;
        var w = layout.Workers!;
        var n = layout.Notifier!;
        var b = layout.Buffers!;
        var a = layout.Animation!;
        (string Name, int Address, int Width)[] writes =
        [
            ("WakeWorkers",w["Wake"],5),("IdleBarrierSleep0",w["Barrier"]+0x29,4),("WorkerSpin",w["Worker"],5),
            ("NotifierInsertExit",n["Insert"]+0x50,5),("NotifierRemoveExit",n["Remove"]+0x62,5),
            ("NotifierLoop1",n["Loop1"],5),("NotifierLoop2",n["Loop2"],5),("FontMap",layout.Font!["Font"],5),
            ("CbReuse",b["Acquire"]+0x5A,5),("CbCommit",b["Commit"]+0x70,5),("Single",layout.Single!["Single"],5),
            ("Pose",layout.Pose!["Pose"]+0x20,5),("Finish",a["Finish"],5),("Sample",a["Sample"]+0xB1,5),
            ("Gather",layout.Gather!["Gather"]+0x98,5),("LocalCopy",layout.LocalCopy!["LocalCopy"]+0x19,5),
            ("BindCopy",layout.BindCopy!["BindCopy"]+0x18,5)
        ];
        foreach (var (name,address,width) in writes)
            Check("site "+name,baseline.Authorize(name,address,file.AsSpan(Offset(address),width),Live));
        Check("header conflict",!Plan(0).Any);
        Check("loaded ImageBase must match the actual base",!Plan(loadedBase:LoadedBase+0x10000).Any);
        Check("unrelocated header without a base is rejected",!Compatibility.Inspect(file,true,pe.PEHeader!.SizeOfImage,Live).Any);
        Check("size mismatch",!Compatibility.Inspect(file,true,1).Any);
        Check("exception directory conflict",!Plan(pe.PEHeader!.ExceptionTableDirectory.RelativeVirtualAddress).Any);
        var noAvx = Compatibility.Inspect(file,false);
        Check("no AVX",!noAvx.Allowed("Pose") && !noAvx.Allowed("LocalCopy") && !noAvx.Allowed("BindCopy") && noAvx.Allowed("Workers"));
        var worker = Plan(w["Wake"]);
        Check("worker dependencies",!worker.Allowed("Workers") && !worker.Allowed("WorkerSpin") &&
            !worker.Allowed("Barrier") && worker.Allowed("CbReuse"));
        var sleep = Plan(w["SleepZero"]);
        Check("sleep helper",sleep.Allowed("Workers") && !sleep.Allowed("Barrier") && !sleep.Allowed("WorkerSpin"));
        var cb = Plan(b["Acquire"]);
        Check("reuse blocks stash",!cb.Allowed("CbReuse") && !cb.Allowed("CbStash") && cb.Allowed("Workers"));
        var stash = Plan(b["Commit"]);
        Check("stash preserves reuse",stash.Allowed("CbReuse") && !stash.Allowed("CbStash"));
        var lod = Plan(a["Sample"]);
        Check("both LOD sites blocked",lod.Start("Finish")==null && lod.Start("Sample")==null && lod.Allowed("Gather"));
        var notifier = Plan(n["Loop2"]);
        Check("notification group",notifier.Start("NotifierInsertExit")==null && notifier.Start("NotifierLoop1")==null);
        Check("report actual installation",baseline.Report(m=>m!="Workers").Contains("Workers  SKIP not installed"));
        Check("animation clock conflict",!Plan(a["Clock"]).Allowed("LOD"));
        Check("allocator conflict",!Plan(b["Allocator"]).Allowed("CbReuse"));
        Check("pose constant conflict",!Plan(layout.Pose["Half"]).Allowed("Pose"));
        Check("notifier helper conflict",!Plan(n["Texture"]).Allowed("Notifier"));
        Check("gather helper conflict",!Plan(layout.Gather["Merge"]).Allowed("Gather"));
        if (!baseline.IsReferenceLayout)
        {
            Console.WriteLine("[SKIP] CN-specific mutation tests require the reference image.");
            return;
        }
        var wake = file.AsSpan(Offset(0x610B0),5).ToArray();
        Check("verified write",baseline.Authorize("WakeWorkers",0x610B0,wake,Live));
        Check("wrong address",!Plan().Authorize("WakeWorkers",0x610B1,wake,Live));
        Check("wrong length",!Plan().Authorize("WakeWorkers",0x610B0,wake[..4],Live));
        Check("wrong bytes",!Plan().Authorize("WakeWorkers",0x610B0,new byte[5],Live));
        file[Offset(0x610B0)+35] ^= 1;
        Check("race outside write span",!baseline.Authorize("WakeWorkers",0x610B0,wake,Live) && !baseline.Allowed("WorkerSpin"));
        file[Offset(0x610B0)+35] ^= 1;
        file[pe.CoffHeaderStartOffset+4] ^= 1;
        file[pe.PEHeaderStartOffset+64] ^= 1;
        file[pe.SectionHeaders.Single(x=>x.Name==".rsrc").PointerToRawData+123] ^= 1;
        var metadata = Plan();
        Check("timestamp, checksum and resource changes",Compatibility.Modules.All(metadata.Allowed));
        file[pe.CoffHeaderStartOffset+4] ^= 1;
        file[pe.PEHeaderStartOffset+64] ^= 1;
        file[pe.SectionHeaders.Single(x=>x.Name==".rsrc").PointerToRawData+123] ^= 1;
        file[Offset(0x21DA50)+70] ^= 1;
        var changedCb = Plan();
        Check("disk change isolated to reuse and stash",Compatibility.Modules.Where(x=>!changedCb.Allowed(x)).SequenceEqual(["CbReuse","CbStash"]));
        Check("changed code needs review",changedCb.Reason("CbReuse")!.StartsWith("REVIEW"));
        file[Offset(0x21DA50)+70] ^= 1;
        file[Offset(0x6E8A60)+80] ^= 1;
        var changedFont = Plan();
        Check("font change isolated",Compatibility.Modules.Where(x=>!changedFont.Allowed(x)).SequenceEqual(["FontMap"]));
        file[Offset(0x6E8A60)+80] ^= 1;
        // A different build may relocate a complete, position-independent block.
        // Work on the in-memory snapshot only. Restore every byte afterwards.
        const int font = 0x6E8A60, destination = font + 0x400, size = 0xC8;
        var backup = file.AsSpan(Offset(destination),size).ToArray();
        file[pe.CoffHeaderStartOffset+4] ^= 1;
        file.AsSpan(Offset(font),size).CopyTo(file.AsSpan(Offset(destination)));
        var duplicate = Plan();
        Check("ambiguous relocated site", !duplicate.Allowed("FontMap") && duplicate.Allowed("Workers") &&
            duplicate.Reason("FontMap")!.Contains("ambiguous"));
        file[Offset(font)] ^= 1;
        var shifted = Plan();
        Check("relocated group", Compatibility.Modules.All(shifted.Allowed) && shifted.Start("FontMap")==destination);
        Check("relocated group write", shifted.Authorize("FontMap",destination,file.AsSpan(Offset(destination),5),Live));
        Check("no fallback to old site", !shifted.Authorize("FontMap",font,file.AsSpan(Offset(destination),5),Live));
        var conflict = Plan(destination);
        Check("relocated conflict isolated", !conflict.Allowed("FontMap") && conflict.Allowed("Workers"));
        file[Offset(destination)+size-1] ^= 1;
        Check("changed relocated tail", !Plan().Allowed("FontMap"));
        backup.CopyTo(file,Offset(destination));
        file[Offset(font)] ^= 1;
        file[pe.CoffHeaderStartOffset+4] ^= 1;

        file[Offset(0x610B0)-1] ^= 1;
        Check("outside window invalidates fixed addresses",Compatibility.Modules.Count(Plan().Allowed)==2);
        file[Offset(0x610B0)-1] ^= 1;
        file[pe.SectionHeaders.Single(x=>x.Name==".data").PointerToRawData] ^= 1;
        var unknown = Plan();
        Check("data layout changed",Compatibility.Modules.Where(unknown.Allowed).SequenceEqual(["LocalCopy","BindCopy"]));
        Check("unreviewed fixed site",!unknown.Authorize("WakeWorkers",0x610B0,wake,Live));
        var local = Compatibility.Leaves[0];
        var bind = Compatibility.Leaves[1];
        int src = Offset(local.Original), dst = Offset(bind.Original);
        file.AsSpan(dst,bind.Length).Fill(0xCC);
        file.AsSpan(src,local.Length).CopyTo(file.AsSpan(dst));
        Check("duplicate full body in PE", !Plan().Any);
        file[src+30] ^= 1;
        var moved = Plan();
        Check("moved leaf only",moved.Start("LocalCopy")==bind.Original && !moved.Allowed("BindCopy"));
        Check("migration reported",moved.Report().Contains("relocated"));
        var saved = file.AsSpan(dst+local.Offset,5).ToArray();
        Check("new address accepted",moved.Authorize("LocalCopy",bind.Original+local.Offset,saved,Live));
        Check("old address denied",!Plan().Authorize("LocalCopy",local.Original+local.Offset,saved,Live));
        Check("relocated live conflict",!Plan(bind.Original).Any);
        file[dst+local.Length-1] ^= 1;
        Check("changed return path",!Plan().Any);
    }
}
