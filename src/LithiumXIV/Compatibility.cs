using System.Buffers;
using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using P = LithiumXIV.ClientPatterns;

namespace LithiumXIV;

// Pure preflight, shared by the plugin and the offline inspector. No process
// access, patching, user-supplied offsets or persisted approvals in this layer.
internal sealed partial class Compatibility
{
    internal delegate bool Match(int rva, ReadOnlySpan<byte> expected);
    internal sealed record Site(string Name, string Module, int Start, int Length, int Offset = 0, int Width = 5)
    {
        internal int Address => Start + Offset;
        // Only the reviewed Single NOP may require a 16-byte atomic exchange.
        internal bool FitsAtomicWrite => (Address & 7) + Width <= 8 ||
            (Name == "Single" && Width == 5 && (Address & 15) + Width <= 16);
    }

    internal const int SingleOffset = 0x0B, GatherOffset = 0x70;

    // CN 2026.11.25.0000.0000. Hash every byte outside reviewed windows,
    // excluding the timestamp, checksum and original resource payload.
    // Each excluded code window has a separate, mandatory SHA-256 check.
    private const int ReferenceStamp = 0x6B05C74F;
    private const string Layout = "A0C6E3307FFAB2947189E8E7B7FBC66A009AD4B0C74EBA3F8A4723790C8FDB61";
    private const int MaxFileSize = 256 * 1024 * 1024;
    private const int ResourceStart = 0x2AF1000, ResourceEnd = 0x30CA200;
    private const int TextOrigin = 0x1000, TextOffset = 0x400, TextLength = 0x2108902;

    private static readonly Site[] ReferenceSites =
    [
        new("WakeWorkers","Workers",0x610B0,0x66),
        new("IdleBarrierSleep0","Barrier",0x617B4,0x4B,0x45,4),
        new("WorkerSpin","WorkerSpin",0x60200,0x1C5,0x30),
        new("NotifierInsertExit","Notifier",0x216630,0x57,0x50),
        new("NotifierRemoveExit","Notifier",0x216690,0x75,0x62),
        new("NotifierLoop1","Notifier",0x226E88,30),
        new("NotifierLoop2","Notifier",0x2272A2,32),
        new("FontMap","FontMap",0x6E8A60,0xC8),
        new("CbReuse","CbReuse",0x21DA50,0xBA,0x5A),
        new("CbCommit","CbStash",0x232080,0xD9,0x70),
        new("Single","Single",0x618FA,0xD5,SingleOffset),
        new("Pose","Pose",0x1EFCEB0,0x1B6,0x20),
        new("Finish","LOD",0x258E40,0xBB),
        new("Sample","LOD",0x25D520,0x2CD,0xB1),
        new("Gather","Gather",0x23BBB0,0x21B,GatherOffset)
    ];

    private static string ExpectedHash(string site) => site switch
    {
        "WorkerSpin" => "21A2ED31A8E5B2F2D34FE2D99ECAE9FB79A1E9755110CE3DDF79375A35EDB5ED",
        "WakeWorkers" => "70E198CA160E317EA10533EF706A6BA52EFB3C6D5C0AEF51368033E6DC3C4FD6",
        "IdleBarrierSleep0" => "9CD2C3C7480CC4766FBA937F16FF3898D11FAA0CEDCEFB69B92825DA34FB8E7B",
        "Single" => "1FEFF34611E537F01ACFB84EABEE34660E9E0EBD4163E9122DEC0C48874C9786",
        "NotifierInsertExit" => "3C9B957070598E5DD4DD99BB6BAA4C74E917F35B110304AE58A5DB139C8E7C8E",
        "NotifierRemoveExit" => "21CDA0A6E7CC2EEF43127B6D71BB7F303D2B0A513A831720D87BCCFCACA9F352",
        "CbReuse" => "EDE4526AD18EABFE6C5B5E481F4E11E63D02FECDCDCF3F495077DB2AD149C0E3",
        "NotifierLoop1" => "8310CA782FC73C4125B2ADEB443FB56E29DD727D3C2B99448BD005592215B88F",
        "NotifierLoop2" => "EAAE91D511206F22A4C11ADE4310C5665B9A6C8E226F6754AC2B3AF83C4430AA",
        "CbCommit" => "75C4564C70118CA616F4DC2616585293E40293A10E7FC615F6BF3E20FBF2F144",
        "Gather" => "21446728FF4F0F48E09BC0B245048B4F629737C72D7EEBEFD559BCD19EFD8368",
        "Finish" => "A62276F75813FCADA5DA93A48198D31E41CDDE161DDDF9E140597D6682570501",
        "Sample" => "1EDF39F65CC7330BE970304EF1F923D5413F49FD31805367B5BC406C73DDB325",
        "FontMap" => "E40C98A51EB660B486DB1BC47BDE410DCB47E099448D567A8168AA1B903EC07D",
        "Pose" => "CF7D63C5A6D3BD7EFE1DFCB36F4CBED91002B070A0D02568F2A9F1DCB077D76E",
        _ => throw new InvalidDataException("Missing compatibility profile")
    };

    // The two leaf routines also require an exact boundary and no unwind record.
    // The prefix only locates candidates. The complete byte sequence, including
    // every branch, both tails and field offsets, must match before use.
    internal sealed record Leaf(string Name, int Original, int Length, int Offset, string Prefix, string Hash);
    internal static readonly Leaf[] Leaves =
    [
        new("LocalCopy",0x1EFCB20,0x5B,0x19,"488B014C8BC14C634830488B02488B5108438D0C4985C974",
            "B77CD96E0687C7F37F0A71F44E2A82520313DC98B168B998F36C7E52E9D99D8C"),
        new("BindCopy",0x1EFDA60,0x8F,0x18,"488B014C8BC94C8B4108488B50388B40308D0C4085C9741C",
            "75E20CAA3FDAAC3BBDBA84C8CF5AC278C9999EA4976D3B912F34281D2D8B7551")
    ];

    internal static readonly string[] Modules = ReferenceSites.Select(s => s.Module).Concat(Leaves.Select(l => l.Name)).Distinct().ToArray();
    private readonly Dictionary<string, string> blocked = new();
    private readonly Dictionary<string, (Site Site, byte[] Original)> sites = new();
    private readonly Dictionary<string, string> notes = new();
    internal bool IsReferenceLayout { get; private set; }
    internal bool IsExactReferenceCode { get; private set; }
    internal ClientResolver? LayoutResolver { get; private set; }
    internal string Image { get; private set; } = "unverified";
    internal bool Any => Modules.Any(Allowed);
    internal bool Allowed(string module) => !blocked.ContainsKey(module) && sites.Values.Any(x => x.Site.Module == module);
    internal string? Reason(string module) => blocked.GetValueOrDefault(module);
    internal int? Start(string name) => sites.TryGetValue(name, out var entry) && Allowed(entry.Site.Module) ? entry.Site.Start : null;

    internal void Reject(string module, string reason)
    {
        if (!blocked.TryAdd(module, reason)) return;
        switch (module)
        {
            case "Workers": Reject("Barrier", "SKIP requires Workers"); break;
            case "Barrier": Reject("WorkerSpin", "SKIP requires Barrier"); break;
            case "CbReuse": Reject("CbStash", "SKIP requires CbReuse"); break;
        }
    }

    internal void ReportFailedRollback(string module) =>
        blocked[module] = "REVIEW rollback failed, restart the game before reloading";

    internal static Compatibility Disabled(string reason)
    {
        var plan = new Compatibility();
        foreach (var module in Modules) plan.blocked[module] = "SKIP " + reason;
        return plan;
    }

    internal string Report(Func<string,bool>? installed = null)
    {
        string Line(string m)
        {
            if (blocked.TryGetValue(m, out var error)) return $"{m}  {error}";
            if (!Allowed(m) || installed != null && !installed(m)) return $"{m}  SKIP not installed";
            return $"{m}  {(installed == null ? "READY" : "PASS")}{notes.GetValueOrDefault(m)}";
        }
        return Image + "\n" + string.Join("\n", Modules.Select(Line));
    }

    internal bool Authorize(string name, long rva, ReadOnlySpan<byte> expected, Match live)
    {
        if (!sites.TryGetValue(name, out var x) || !Allowed(x.Site.Module)) return false;
        var s = x.Site;
        if (rva == s.Address && expected.Length == s.Width &&
            expected.SequenceEqual(x.Original.AsSpan(s.Offset,s.Width)) && live(s.Start,x.Original)) return true;
        Reject(s.Module, "SKIP site changed before write");
        return false;
    }

    internal static Compatibility Inspect(string path, bool avx, int? mappedSize = null, Match? live = null, ulong? loadedBase = null)
    {
        using var stream = File.OpenRead(path);
        long size = stream.Length;
        if (size is < 512 or > MaxFileSize) return Disabled("invalid file size");
        // Prefetch one private snapshot. The reader owns and releases the native
        // buffer, so loading does not leave a full executable on the managed heap.
        using var reader = new PEReader(stream, PEStreamOptions.PrefetchEntireImage | PEStreamOptions.LeaveOpen, (int)size);
        return Inspect(reader,avx,mappedSize,live,loadedBase);
    }

    // The loader stores the actual load address in the mapped OptionalHeader.ImageBase
    // whenever the image is relocated (always, under ASLR). Every other header byte must match.
    private static bool LiveHeaders(ReadOnlySpan<byte> file, PEHeaders headers, Match live, ulong? loadedBase)
    {
        var expected = file[..headers.PEHeader!.SizeOfHeaders].ToArray();
        if (loadedBase is ulong actual)
            BinaryPrimitives.WriteUInt64LittleEndian(expected.AsSpan(headers.PEHeaderStartOffset+24,8),actual);
        return live(0,expected);
    }

    internal static Compatibility Inspect(byte[] file, bool avx, int? mappedSize = null, Match? live = null, ulong? loadedBase = null)
    {
        if (file.Length is < 512 or > MaxFileSize) return Disabled("invalid file size");
        // Offline fixtures own their arrays and keep them stable during inspection.
        using var reader = new PEReader(ImmutableCollectionsMarshal.AsImmutableArray(file));
        return Inspect(reader,avx,mappedSize,live,loadedBase);
    }

    private static Compatibility Inspect(PEReader reader, bool avx, int? mappedSize, Match? live, ulong? loadedBase)
    {
        var image = reader.GetEntireImage();
        var file = image.AsSpan();
        var headers = reader.PEHeaders;
        var pe = headers.PEHeader;
        if (pe == null || headers.CoffHeader.Machine != Machine.Amd64 || pe.Magic != PEMagic.PE32Plus ||
            headers.IsDll || pe.SizeOfImage <= 0 || pe.SizeOfImage > MaxFileSize ||
            pe.SizeOfHeaders < 64 || pe.SizeOfHeaders > Math.Min(65536,file.Length) ||
            headers.PEHeaderStartOffset + headers.CoffHeader.SizeOfOptionalHeader + 40L*headers.SectionHeaders.Length > pe.SizeOfHeaders ||
            (mappedSize.HasValue && mappedSize.Value != pe.SizeOfImage) ||
            (live != null && !LiveHeaders(file,headers,live,loadedBase)))
            return Disabled("image/header mismatch");

        var sections = headers.SectionHeaders;
        if (sections.Length is 0 or > 96) return Disabled("section count");
        int previous = pe.SizeOfHeaders;
        foreach (var s in sections.OrderBy(s => s.VirtualAddress))
        {
            int span = Math.Max(s.VirtualSize,s.SizeOfRawData);
            if (s.VirtualSize <= 0 || s.SizeOfRawData < 0 || s.VirtualAddress < previous ||
                span > pe.SizeOfImage - s.VirtualAddress ||
                s.SizeOfRawData > 0 && (s.PointerToRawData < pe.SizeOfHeaders ||
                    s.PointerToRawData > file.Length - s.SizeOfRawData))
                return Disabled("section bounds");
            previous = s.VirtualAddress + span;
        }
        previous = pe.SizeOfHeaders;
        foreach (var s in sections.Where(s => s.SizeOfRawData > 0).OrderBy(s => s.PointerToRawData))
        {
            if (s.PointerToRawData < previous) return Disabled("overlapping raw sections");
            previous = s.PointerToRawData + s.SizeOfRawData;
        }
        var executable = sections.Where(s => s.SectionCharacteristics.HasFlag(SectionCharacteristics.MemExecute)).ToArray();
        if (executable.Length != 1 || executable[0].Name != ".text" ||
            pe.AddressOfEntryPoint < executable[0].VirtualAddress ||
            pe.AddressOfEntryPoint-executable[0].VirtualAddress >= Math.Min(executable[0].VirtualSize,executable[0].SizeOfRawData) ||
            executable[0].SectionCharacteristics.HasFlag(SectionCharacteristics.MemWrite) ||
            !executable[0].SectionCharacteristics.HasFlag(SectionCharacteristics.MemRead))
            return Disabled("unexpected code section");
        var section = executable[0];
        int origin = section.VirtualAddress;
        var code = file.Slice(section.PointerToRawData,Math.Min(section.VirtualSize,section.SizeOfRawData));
        var dir = pe.ExceptionTableDirectory;
        var pdata = sections.FirstOrDefault(s => s.Name == ".pdata");
        if (dir.RelativeVirtualAddress != pdata.VirtualAddress || dir.Size <= 0 || dir.Size % 12 != 0 ||
            pdata.SectionCharacteristics.HasFlag(SectionCharacteristics.MemWrite) ||
            dir.Size > Math.Min(pdata.SizeOfRawData,pdata.VirtualSize)) return Disabled("exception table");
        var table = file.Slice(pdata.PointerToRawData,dir.Size);
        if (live != null && !live(dir.RelativeVirtualAddress,table)) return Disabled("exception table changed");

        // Layout alone excludes the patch windows. A duplicate signature could
        // hide in any one of them. Require every excluded byte as well before
        // reusing the reference image's unique hits. All other images get a full scan.
        bool verified = SameLayout(file, headers);
        bool exact = verified && SameCode(section, code);
        var layout = new ClientResolver(reader, exactReference:exact);
        var plan = new Compatibility { LayoutResolver = layout, IsReferenceLayout = verified, IsExactReferenceCode = exact };
        // A stamp can only restrict a match. Never use it to authorize a site.
        bool changedReference = !verified && headers.CoffHeader.TimeDateStamp == ReferenceStamp;
        string mode = verified ? "verified CN layout" : changedReference ? "CN layout mismatch" : "per-module signatures";
        plan.Image = $"PE {headers.CoffHeader.TimeDateStamp:X8} / {mode}";

        // Bind the reviewed write offsets to the resolved blocks. The two shorter
        // signatures start inside the original CN windows. On the reference layout
        // check the larger windows too, including all unnormalized displacements.
        void Group(string key, ClientGroup? group, params (string Name, Pattern Pattern)[] bindings)
        {
            foreach (var (name, pattern) in bindings)
            {
                var reference = ReferenceSites.Single(s => s.Name == name);
                if (changedReference)
                {
                    plan.Reject(reference.Module, "REVIEW reference layout changed");
                    continue;
                }
                if (group == null)
                {
                    plan.Reject(reference.Module, $"REVIEW {key}: {layout.Failures[key]}");
                    continue;
                }
                var block = group[pattern];
                int offset = name switch { "IdleBarrierSleep0" => 0x29, "WorkerSpin" => 0, _ => reference.Offset };
                var site = reference with { Start = block.Rva, Length = block.Bytes.Length, Offset = offset };
                if (verified)
                {
                    var bytes = image.AsSpan().Slice(section.PointerToRawData + reference.Start - origin,reference.Length);
                    if (site.Address != reference.Address || !HasHash(bytes, ExpectedHash(name)))
                        plan.Reject(reference.Module, $"REVIEW {name} code changed");
                    else plan.Check(reference,bytes,live);
                }
                else
                {
                    plan.Check(site,block.Bytes,live);
                    if (site.Address != reference.Address) plan.notes[site.Module] = " relocated";
                }
            }
            if (live == null || group == null) return;
            foreach (var (pattern, block) in group.Blocks)
            {
                if (bindings.Any(b => b.Pattern == pattern) || live(block.Rva,block.Bytes)) continue;
                foreach (var binding in bindings)
                    plan.Reject(ReferenceSites.Single(s => s.Name == binding.Name).Module, $"SKIP {pattern.Name} helper changed");
            }
        }

        Group("Workers",layout.Workers,("WakeWorkers",P.Wake),("IdleBarrierSleep0",P.Barrier),("WorkerSpin",P.Worker));
        Group("Notifier",layout.Notifier,("NotifierInsertExit",P.Insert),("NotifierRemoveExit",P.Remove),
            ("NotifierLoop1",P.Loop1),("NotifierLoop2",P.Loop2));
        Group("Font",layout.Font,("FontMap",P.Font));
        Group("Buffers",layout.Buffers,("CbReuse",P.Acquire),("CbCommit",P.Commit));
        Group("Single",layout.Single,("Single",P.Single));
        Group("Pose",layout.Pose,("Pose",P.Pose));
        Group("Animation",layout.Animation,("Finish",P.Finish),("Sample",P.Sample));
        Group("Gather",layout.Gather,("Gather",P.Gather));
        if (live != null && layout.SleepThunk is { } sleep && !live(sleep.Rva,sleep.Bytes))
            plan.Reject("Barrier","SKIP sleep helper changed");
        if (live != null && layout.PoseConstant is { } half && !live(half.Rva,half.Bytes))
            plan.Reject("Pose","SKIP pose constant changed");
        if (!avx) plan.Reject("Pose","SKIP AVX unavailable");

        foreach (var spec in Leaves)
        {
            if (!avx) { plan.Reject(spec.Name,"SKIP AVX unavailable"); continue; }
            var result = Locate(spec,code,origin,table,exact);
            if (result.Site is not { } site) { plan.Reject(spec.Name,result.Error!); continue; }
            var resolved = spec.Name == "LocalCopy" ? layout.LocalCopy : layout.BindCopy;
            if (resolved == null || resolved[spec.Name] != site.Start)
            {
                plan.Reject(spec.Name,"REVIEW leaf signature mismatch");
                continue;
            }
            plan.Check(site,code.Slice(site.Start-origin,site.Length),live);
            if (site.Start != spec.Original) plan.notes[site.Name] = $" relocated +0x{site.Start:X}";
        }
        return plan;
    }

    private static bool HasHash(ReadOnlySpan<byte> bytes, string expected)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        if (Convert.FromHexString(expected, digest, out _, out int size) != OperationStatus.Done || size != digest.Length)
            return false;
        SHA256.HashData(bytes, hash);
        return hash.SequenceEqual(digest);
    }

    private static bool SameCode(SectionHeader section, ReadOnlySpan<byte> code)
    {
        if (section.VirtualAddress != TextOrigin || section.PointerToRawData != TextOffset || code.Length != TextLength)
            return false;
        foreach (var s in ReferenceSites)
            if (!HasHash(code.Slice(s.Start - TextOrigin, s.Length), ExpectedHash(s.Name))) return false;
        foreach (var leaf in Leaves)
            if (!HasHash(code.Slice(leaf.Original - TextOrigin, leaf.Length), leaf.Hash)) return false;
        return true;
    }

    private static bool SameLayout(ReadOnlySpan<byte> file, PEHeaders headers)
    {
        if (file.Length != 51916032 || headers.CoffHeaderStartOffset != 0x19C || headers.PEHeaderStartOffset != 0x1B0)
            return false;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        int stamp = headers.CoffHeaderStartOffset + 4, checksum = headers.PEHeaderStartOffset + 64;
        hash.AppendData(file[..stamp]);
        hash.AppendData(file[(stamp+4)..checksum]);
        int cursor = checksum+4;
        var windows = ReferenceSites.Select(s => (Start:s.Start, Length:s.Length))
            .Concat(Leaves.Select(s => (Start:s.Original, Length:s.Length)));
        foreach (var window in windows.OrderBy(s => s.Start))
        {
            // Fixed file offsets, never derived from an untrusted section table.
            int begin = window.Start-TextOrigin+TextOffset;
            if (begin < cursor || begin > ResourceStart-window.Length) return false;
            hash.AppendData(file[cursor..begin]);
            cursor = begin+window.Length;
        }
        hash.AppendData(file[cursor..ResourceStart]);
        hash.AppendData(file[ResourceEnd..]);
        return Convert.ToHexString(hash.GetHashAndReset()) == Layout;
    }

    private void Check(Site s, ReadOnlySpan<byte> bytes, Match? live)
    {
        if (s.Offset < 0 || s.Offset+s.Width > bytes.Length || !s.FitsAtomicWrite)
            Reject(s.Module,"SKIP invalid atomic span");
        else if (live != null && !live(s.Start,bytes))
            Reject(s.Module,"SKIP live code conflict");
        else sites.Add(s.Name,(s,bytes.ToArray()));
    }

    internal static (Site? Site,string? Error) Locate(Leaf spec, ReadOnlySpan<byte> code, int origin, ReadOnlySpan<byte> table) =>
        Locate(spec, code, origin, table, false);

    private static (Site? Site,string? Error) Locate(Leaf spec, ReadOnlySpan<byte> code, int origin, ReadOnlySpan<byte> table, bool exact)
    {
        var prefix = Convert.FromHexString(spec.Prefix);
        int found = -1, candidates = 0;
        // On an identical image the original prefix is unique. Keep the same
        // prefix, full function, alignment, sentinel and unwind checks.
        int last = exact ? spec.Original - origin : code.Length - spec.Length;
        for (int pos = exact ? last : 0; pos <= last;)
        {
            int index = code[pos..(last + spec.Length)].IndexOf(prefix);
            if (index < 0) break;
            int start = pos + index;
            if (start > last) break;
            pos = start+1;
            if (++candidates > 64) return (null,"SKIP excessive candidates");
            if (!HasHash(code.Slice(start,spec.Length), spec.Hash)) continue;
            if (found >= 0) return (null,"SKIP ambiguous function");
            found = start;
        }
        if (found < 0) return (null,"REVIEW full function not found");
        int rva = checked(origin+found);
        if ((rva & 15) != 0 || found == 0 || code[found-1] != 0xCC ||
            found+spec.Length >= code.Length || code[found+spec.Length] != 0xCC)
            return (null,"REVIEW function boundary");
        for (int i=0; i<table.Length; i+=12)
        {
            int begin = BinaryPrimitives.ReadInt32LittleEndian(table[i..]);
            int end = BinaryPrimitives.ReadInt32LittleEndian(table[(i+4)..]);
            if (begin < 0 || begin >= end || begin < rva+spec.Length && end > rva)
                return (null,"REVIEW leaf unwind mismatch");
        }
        return (new Site(spec.Name,spec.Name,rva,spec.Length,spec.Offset),null);
    }
}
