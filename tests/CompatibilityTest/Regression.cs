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

    private static void TestScanner(byte[] body)
    {
        var pattern = new Pattern("fixture", body.Length, 9, Convert.ToHexString(body[9..25]),
            Convert.ToHexString(SHA256.HashData(body)));
        var other = new Pattern("absent", 2, 0, "FFFF", Convert.ToHexString(SHA256.HashData(new byte[] {255,255})));
        bool Reject(Action action, string message)
        {
            try { action(); return false; }
            catch (InvalidDataException e) { return e.Message.Contains(message); }
        }
        const int origin = 0x1000;
        foreach (int start in new[] { 0, Pattern.Chunk - 16, Pattern.Chunk - 1, Pattern.Chunk, Pattern.Chunk + 1 })
        {
            byte[] text = new byte[start + body.Length];
            body.CopyTo(text, start);
            var scan = new Pattern.Scanner(text, origin, pattern, other);
            Check($"chunk start {start}, exact end", scan.Find(pattern).Rva == origin + start);
            Check($"chunk missing {start}", Reject(() => scan.Find(other), "mismatch"));
        }
        byte[] twins = new byte[Pattern.Chunk * 2 + body.Length];
        body.CopyTo(twins, Pattern.Chunk - 16);
        body.CopyTo(twins, Pattern.Chunk * 2);
        var both = new Pattern.Scanner(twins, origin, pattern);
        Check("duplicates across chunks", Reject(() => both.Find(pattern), "ambiguous"));
        Check("called helper still uses exact target", both.Find(pattern, origin + Pattern.Chunk * 2).Rva == origin + Pattern.Chunk * 2);
        Check("invalid target despite cached matches", Reject(() => both.Find(pattern, origin), "mismatch"));
        Check("truncated final chunk", Reject(() => new Pattern.Scanner(body[..^1], origin, pattern).Find(pattern), "mismatch"));
        byte[] repeated = [1, 1, 1, 1];
        var overlap = new Pattern("overlap", 3, 0, "0101", Convert.ToHexString(SHA256.HashData(repeated[..3])));
        Check("overlapping anchors", Reject(() => new Pattern.Scanner(repeated, origin, overlap).Find(overlap), "ambiguous"));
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
        var crowded = new byte[65 * body.Length];
        for (int i = 0; i < 65; i++) body.AsSpan(0,8).CopyTo(crowded.AsSpan(i * body.Length));
        Check("leaf candidate limit",Compatibility.Locate(leaf,crowded,0x1000,[]).Error=="SKIP excessive candidates");
        TestScanner(body);
        var blocked = Compatibility.Disabled("test");
        Check("empty plan", !blocked.Any && Compatibility.Modules.All(m=>!blocked.Allowed(m)));
        Check("unlisted site",!blocked.Authorize("unknown",0,[],(_,_)=>throw new Exception()));
        Check("disabled report",blocked.Report().Contains("SKIP test"));
        Check("only Single may cross a qword",
            new Compatibility.Site("Single","Single",0x1005,11).FitsAtomicWrite &&
            !new Compatibility.Site("Gather","Gather",0x1005,11).FitsAtomicWrite &&
            !new Compatibility.Site("Single","Single",0x100D,11).FitsAtomicWrite);
        try { Check("invalid image",!Compatibility.Inspect(new byte[1024],true).Any); }
        catch (BadImageFormatException) { Check("invalid PE rejected",true); }
        if (string.IsNullOrWhiteSpace(path)) Console.WriteLine("[SKIP] Set FOPT_GAME_EXE for baseline image tests.");
        else Client(path,File.ReadAllBytes(path));
        Console.WriteLine($"PASS {passed} compatibility tests");
        return 0;
    }

    private static void Client(string path, byte[] file)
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
        long before = GC.GetAllocatedBytesForCurrentThread();
        var disk = Compatibility.Inspect(path,true);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Check("private file snapshot has the same report",disk.Report()==baseline.Report());
        Check("no managed file or text copy",allocated < file.Length / 8);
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
            ("CbReuse",b["Acquire"]+0x5A,5),("CbCommit",b["Commit"]+0x70,5),("Single",layout.Single!["Single"]+0x0B,5),
            ("Pose",layout.Pose!["Pose"]+0x20,5),("Finish",a["Finish"],5),("Sample",a["Sample"]+0xB1,5),
            ("Gather",layout.Gather!["Gather"]+Compatibility.GatherOffset,5),("LocalCopy",layout.LocalCopy!["LocalCopy"]+0x19,5),
            ("BindCopy",layout.BindCopy!["BindCopy"]+0x18,5)
        ];
        foreach (var (name,address,width) in writes)
        {
            Check("site "+name,baseline.Authorize(name,address,file.AsSpan(Offset(address),width),Live));
            Check("site after file snapshot released "+name,disk.Authorize(name,address,file.AsSpan(Offset(address),width),Live));
        }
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
            Check("non-reference uses unrestricted search",!baseline.IsExactReferenceCode && !disk.IsExactReferenceCode);
            Console.WriteLine("[SKIP] CN-specific mutation tests require the reference image.");
            return;
        }
        Check("complete CN image uses reference index",baseline.IsExactReferenceCode && disk.IsExactReferenceCode);
        var section = pe.SectionHeaders.Single(x=>x.Name==".text");
        var code = file.AsSpan(section.PointerToRawData,Math.Min(section.VirtualSize,section.SizeOfRawData));
        foreach (var (pattern,rva) in ClientResolver.ReferenceSearches)
        {
            // Find without a call target must scan every possible start and reject duplicates.
            var unique = pattern.Find(code,section.VirtualAddress);
            Check("unrestricted unique match "+pattern.Name,unique.Rva==rva);
        }
        var dir = pe.PEHeader.ExceptionTableDirectory;
        foreach (var leaf in Compatibility.Leaves)
        {
            var prefix = Convert.FromHexString(leaf.Prefix);
            var result = Compatibility.Locate(leaf,code,section.VirtualAddress,file.AsSpan(Offset(dir.RelativeVirtualAddress),dir.Size));
            int at = code.IndexOf(prefix);
            Check("unrestricted unique leaf "+leaf.Name,result.Site?.Start==leaf.Original &&
                at==leaf.Original-section.VirtualAddress && code[(at+1)..].IndexOf(prefix)<0);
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
        Check("timestamp, checksum and resource changes",metadata.IsExactReferenceCode && Compatibility.Modules.All(metadata.Allowed));
        file[pe.CoffHeaderStartOffset+4] ^= 1;
        file[pe.PEHeaderStartOffset+64] ^= 1;
        file[pe.SectionHeaders.Single(x=>x.Name==".rsrc").PointerToRawData+123] ^= 1;
        file[Offset(0x21DA50)+70] ^= 1;
        var changedCb = Plan();
        Check("excluded site change requires full scan",changedCb.IsReferenceLayout && !changedCb.IsExactReferenceCode);
        Check("disk change isolated to reuse and stash",Compatibility.Modules.Where(x=>!changedCb.Allowed(x)).SequenceEqual(["CbReuse","CbStash"]));
        Check("changed code needs review",changedCb.Reason("CbReuse")!.StartsWith("REVIEW"));
        file[Offset(0x21DA50)+70] ^= 1;
        file[Offset(0x6E8A60)+80] ^= 1;
        var changedFont = Plan();
        Check("font change isolated",Compatibility.Modules.Where(x=>!changedFont.Allowed(x)).SequenceEqual(["FontMap"]));
        file[Offset(0x6E8A60)+80] ^= 1;

        // Even a mutation during a preceding live callback must fail the site's
        // independent byte check. Production file snapshots are private.
        bool edited = false;
        var during = Compatibility.Inspect(file,true,pe.PEHeader.SizeOfImage,(rva,bytes) =>
        {
            if (rva == w["Wake"] && !edited)
            {
                file[Offset(0x6E8A60)+80] ^= 1;
                edited = true;
            }
            return Live(rva,bytes);
        },LoadedBase);
        if (edited) file[Offset(0x6E8A60)+80] ^= 1;
        Check("site hash rechecked after resolution",edited && during.IsExactReferenceCode &&
            during.Reason("FontMap")?.Contains("code changed")==true && during.Allowed("Workers"));

        // Reproduce a duplicate inside the unhashed tail of another site's
        // reference window. Layout alone still passes in both cases.
        int tail = Offset(0x60200) + 0x80;
        var originalTail = file.AsSpan(tail,0xC8).ToArray();
        file.AsSpan(Offset(0x6E8A60),0xC8).CopyTo(file.AsSpan(tail));
        var hiddenSite = Plan();
        Check("duplicate in excluded code window",hiddenSite.IsReferenceLayout && !hiddenSite.IsExactReferenceCode &&
            hiddenSite.Reason("FontMap")?.Contains("ambiguous")==true && hiddenSite.Allowed("Workers"));
        originalTail.CopyTo(file,tail);
        var copy = Compatibility.Leaves[0];
        file.AsSpan(Offset(copy.Original),copy.Length).CopyTo(file.AsSpan(tail));
        var hiddenLeaf = Plan();
        Check("duplicate leaf in excluded code window",hiddenLeaf.IsReferenceLayout && !hiddenLeaf.IsExactReferenceCode &&
            hiddenLeaf.Reason(copy.Name)?.Contains("ambiguous")==true && hiddenLeaf.Allowed("BindCopy"));
        originalTail.CopyTo(file,tail);

        // Changing only a normalized displacement must also disable the index.
        file[Offset(w["Wake"])+0x50] ^= 1;
        var importChange = Plan();
        Check("changed normalized rel32",importChange.IsReferenceLayout && !importChange.IsExactReferenceCode &&
            !importChange.Allowed("Workers") && importChange.Allowed("FontMap"));
        file[Offset(w["Wake"])+0x50] ^= 1;
        int sectionSize = pe.PEHeaderStartOffset + pe.CoffHeader.SizeOfOptionalHeader +
            40 * pe.SectionHeaders.IndexOf(section) + 8;
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(sectionSize),section.VirtualSize-1);
        var shorter = Plan();
        Check("changed text bounds invalidate index",!shorter.IsReferenceLayout && !shorter.IsExactReferenceCode &&
            !shorter.Allowed("Workers") && shorter.Allowed("LocalCopy"));
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(sectionSize),section.VirtualSize);
        Check("reference restored",Plan().IsExactReferenceCode);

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
