using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using P = LithiumXIV.ClientPatterns;

namespace LithiumXIV;

internal enum Target { Code, Data, ReadOnly, Import }
internal readonly record struct Operand(int Offset, Target Kind, string Name);

// The anchor only narrows the search. Every byte except the reviewed rel32 fields
// participates in the hash, including internal branches, registers and field offsets.
internal sealed class Pattern(string name, int size, int anchorOffset, string anchorHex, string hash, params Operand[] operands)
{
    public readonly string Name = name;
    public readonly Operand[] Operands = operands;
    private readonly byte[] anchor = Convert.FromHexString(anchorHex);
    private readonly byte[] digest = Convert.FromHexString(hash);

    private bool Matches(ReadOnlySpan<byte> bytes)
    {
        Span<byte> normalized = stackalloc byte[size];
        bytes.CopyTo(normalized);
        foreach (var operand in Operands)
            normalized.Slice(operand.Offset, 4).Clear();
        Span<byte> actual = stackalloc byte[32];
        SHA256.HashData(normalized, actual);
        return actual.SequenceEqual(digest);
    }

    public Block Find(ReadOnlySpan<byte> text, int textRva, int? calledAt = null)
    {
        int found = -1;
        if (calledAt is int address)
        {
            // Some helpers have identical twins. Verify the exact callee of the validated caller.
            int at = address - textRva;
            if (at >= 0 && at <= text.Length - size && Matches(text.Slice(at, size))) found = at;
        }
        else
        {
            for (int from = anchorOffset; from < text.Length;)
            {
                int next = text[from..].IndexOf(anchor);
                if (next < 0) break;
                int at = from + next - anchorOffset;
                from += next + 1;
                if (at > text.Length - size || !Matches(text.Slice(at, size))) continue;
                if (found >= 0) throw new InvalidDataException($"{Name}: ambiguous signature");
                found = at;
            }
        }
        if (found < 0) throw new InvalidDataException($"{Name}: signature mismatch");
        return new(textRva + found, text.Slice(found, size).ToArray());
    }
}

internal sealed record Block(int Rva, byte[] Bytes)
{
    public int Relative(int offset) => checked(Rva + offset + 4 + BinaryPrimitives.ReadInt32LittleEndian(Bytes.AsSpan(offset)));
}

// All references bearing the same name in one group must resolve to the same RVA.
internal sealed class ClientGroup
{
    private readonly Dictionary<string, int> targets = new();
    internal readonly Dictionary<Pattern, Block> Blocks = new();
    internal int? KnownTarget(string key) => targets.TryGetValue(key, out int rva) ? rva : null;
    public int this[string name] => targets[name];
    public Block this[Pattern pattern] => Blocks[pattern];

    internal void Bind(string name, int address)
    {
        if (!targets.TryAdd(name, address) && targets[name] != address)
            throw new InvalidDataException($"inconsistent references to {name}");
    }
}

internal sealed class ClientResolver
{
    public readonly ClientGroup? Workers, Notifier, Font, Buffers, Single, Pose, LocalCopy, BindCopy, Animation, Gather;
    public bool Any => Workers != null || Notifier != null || Font != null || Buffers != null || Single != null ||
                       Pose != null || LocalCopy != null || BindCopy != null || Animation != null || Gather != null;

    // Read the unmodified file for uniqueness and import names. Before publishing any addresses,
    // compare the whole matched range (including displacements) with the running image.
    public ClientResolver(PEReader pe, Action<string> warn, Func<int, byte[], bool>? live = null)
    {
        var headers = pe.PEHeaders;
        var header = headers.PEHeader;
        if (headers.CoffHeader.Machine != Machine.Amd64 || header?.Magic != PEMagic.PE32Plus)
            throw new BadImageFormatException("Expected an x64 PE image");
        SectionHeader Section(string name, SectionCharacteristics required)
        {
            var s = headers.SectionHeaders.Single(s => s.Name == name);
            if ((s.SectionCharacteristics & required) != required || s.VirtualAddress <= 0 || s.VirtualSize <= 0 ||
                s.VirtualAddress > header.SizeOfImage - s.VirtualSize)
                throw new BadImageFormatException($"Invalid {name}");
            return s;
        }

        var text = Section(".text", SectionCharacteristics.MemExecute | SectionCharacteristics.MemRead);
        var data = Section(".data", SectionCharacteristics.MemWrite | SectionCharacteristics.MemRead);
        var read = Section(".rdata", SectionCharacteristics.MemRead);
        var code = pe.GetSectionData(text.VirtualAddress).GetContent();
        var constants = pe.GetSectionData(read.VirtualAddress).GetContent();
        var imports = KernelImports(pe);

        static void Require(bool valid, string reason)
        {
            if (!valid) throw new InvalidDataException(reason);
        }

        void CheckLive(Block block)
        {
            if (live != null && !live(block.Rva, block.Bytes))
                throw new InvalidDataException($"live bytes differ at +0x{block.Rva:X}");
        }

        static bool Contains(SectionHeader s, int address, int width) =>
            address >= s.VirtualAddress && address <= s.VirtualAddress + s.VirtualSize - width;

        void CheckImport(string name, int rva) =>
            Require(imports.TryGetValue(rva, out string? actual) && actual == name, $"expected KERNEL32!{name}");

        ClientGroup? Resolve(string name, Pattern[] patterns, Action<ClientGroup>? validate = null)
        {
            try
            {
                var group = new ClientGroup();
                foreach (var pattern in patterns)
                {
                    var block = pattern.Find(code.AsSpan(), text.VirtualAddress, group.KnownTarget(pattern.Name));
                    CheckLive(block);
                    group.Blocks.Add(pattern, block);
                    group.Bind(pattern.Name, block.Rva);
                    foreach (var op in pattern.Operands)
                    {
                        int rva = block.Relative(op.Offset);
                        switch (op.Kind)
                        {
                            case Target.Import: CheckImport(op.Name, rva); break;
                            case Target.Code: Require(Contains(text, rva, 1), op.Name); break;
                            case Target.Data: Require(Contains(data, rva, 8), op.Name); break;
                            case Target.ReadOnly: Require(Contains(read, rva, 8), op.Name); break;
                        }
                        group.Bind(op.Name, rva);
                    }
                }
                validate?.Invoke(group);
                return group;
            }
            catch (Exception e) when (e is InvalidDataException or OverflowException)
            {
                warn($"{name} skipped: {e.Message}");
                return null;
            }
        }

        Workers = Resolve("Workers", [P.Wake, P.Worker, P.Barrier], g =>
        {
            Require(g["QueueHead"] == g["QueueTail"] + 4 && g["QueueTail"] % 4 == 0, "queue layout");
            int sleep = g["SleepZero"];
            Require(Contains(text, sleep, 9), "Sleep(0) outside code");
            var thunk = new Block(sleep, code.AsSpan(sleep - text.VirtualAddress, 9).ToArray());
            Require(thunk.Bytes.AsSpan(0, 5).SequenceEqual(Convert.FromHexString("33C948FF25")), "Sleep(0) thunk");
            CheckImport("Sleep", thunk.Relative(5));
            CheckLive(thunk);
        });
        Single = Resolve("Single", [P.Single]);
        Notifier = Resolve("Notifier", [P.Insert, P.Remove, P.Loop1, P.Loop2, P.Noop, P.Buffer1, P.Buffer2, P.Buffer3, P.Texture], g =>
        {
            Require(g["Head"] % 8 == 0 && g["Lock"] == g["Head"] + 0x18 && Contains(data, g["Lock"], 40), "lock layout");
            void Pair(int first, int second)
            {
                Span<byte> pair = stackalloc byte[16];
                BinaryPrimitives.WriteUInt64LittleEndian(pair, header.ImageBase + (uint)first);
                BinaryPrimitives.WriteUInt64LittleEndian(pair[8..], header.ImageBase + (uint)second);
                int index = constants.AsSpan().IndexOf(pair);
                Require(index >= 0 && index % 8 == 0, "missing notifier vtable pair");
            }
            Pair(g["Noop"] + 0x10, g["Noop"] + 0x20);
            foreach (var key in new[] { "Buffer1", "Buffer2", "Buffer3" }) Pair(g[key], g[key] + 0x90);
            Pair(g["Texture"], g["Texture"] + 0x110);
        });
        Font = Resolve("Font", [P.Font]);
        Buffers = Resolve("Buffers", [P.Acquire, P.Commit, P.Allocator], g =>
        {
            Require(g["Holder"] % 8 == 0 && g["Small"] != g["Wrapper"], "allocator layout");
            foreach (string key in new[] { "Small", "Wrapper" })
            {
                int table = g[key] - read.VirtualAddress;
                Require(table % 8 == 0 && table <= constants.Length - 40, key);
                foreach (int slot in new[] { 2, 4 })
                {
                    ulong va = BinaryPrimitives.ReadUInt64LittleEndian(constants.AsSpan(table + slot * 8, 8));
                    Require(Contains(text, checked((int)(va - header.ImageBase)), 1), key);
                }
            }
        });
        Pose = Resolve("Pose", [P.Pose], g =>
        {
            int half = g["Half"];
            byte[] expected = Convert.FromHexString("0000003F0000003F0000003F0000003F");
            Require(Contains(data, half, 16) && pe.GetSectionData(half).GetContent(0, 16).AsSpan().SequenceEqual(expected), "pose constant");
            CheckLive(new(half, expected));
        });
        LocalCopy = Resolve("LocalCopy", [P.LocalCopy]);
        BindCopy = Resolve("BindCopy", [P.BindCopy]);
        Animation = Resolve("Animation", [P.Finish, P.Sample, P.Clock, P.BindCopy]);
        Gather = Resolve("Gather", [P.Gather, P.Merge]);
    }

    private static Dictionary<int, string> KernelImports(PEReader pe)
    {
        var result = new Dictionary<int, string>();
        var dir = pe.PEHeaders.PEHeader!.ImportTableDirectory;
        var descriptors = pe.GetSectionData(dir.RelativeVirtualAddress).GetContent(0, dir.Size).AsSpan();
        string Name(int rva)
        {
            var bytes = pe.GetSectionData(rva).GetReader();
            return bytes.ReadUTF8(bytes.IndexOf(0));
        }
        for (; descriptors.Length >= 20; descriptors = descriptors[20..])
        {
            int names = BinaryPrimitives.ReadInt32LittleEndian(descriptors);
            int dll = BinaryPrimitives.ReadInt32LittleEndian(descriptors[12..]);
            int iat = BinaryPrimitives.ReadInt32LittleEndian(descriptors[16..]);
            if (dll == 0) break;
            if (!Name(dll).Equals("kernel32.dll", StringComparison.OrdinalIgnoreCase)) continue;
            var reader = pe.GetSectionData(names == 0 ? iat : names).GetReader();
            for (; reader.RemainingBytes >= 8; iat += 8)
            {
                ulong hint = reader.ReadUInt64();
                if (hint == 0) break;
                if ((hint >> 63) == 0) result.Add(iat, Name(checked((int)hint + 2)));
            }
        }
        return result;
    }
}
