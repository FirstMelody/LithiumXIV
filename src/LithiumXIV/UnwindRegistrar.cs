using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace LithiumXIV;

/// <summary>
/// Registers x64 unwind data for the stubs, so ETW stack walks and exception dispatch can step through them.
/// A stub entered at a function entry only describes its own pushes. A stub entered in the middle of a game function
/// describes its own pushes followed by every unwind code of that function (following chained entries), with the
/// copied codes marked as already executed and stack-relative save slots moved past the stub's own frame. The table
/// and its data live in the resident stub page.
/// </summary>
internal sealed unsafe class UnwindRegistrar
{
    private const byte UnwFlagChainInfo = 0x4;

    [StructLayout(LayoutKind.Sequential)]
    private struct RuntimeFunction
    {
        public uint Begin;
        public uint End;
        public uint UnwindData;
    }

    [DllImport("ntdll.dll")]
    private static extern int RtlAddGrowableFunctionTable(out nint dynamicTable, nint functionTable, uint entryCount, uint maximumEntryCount, nuint rangeBase, nuint rangeEnd);

    [DllImport("ntdll.dll")]
    private static extern void RtlDeleteGrowableFunctionTable(nint dynamicTable);

    [DllImport("ntdll.dll")]
    private static extern RuntimeFunction* RtlLookupFunctionEntry(ulong controlPc, out ulong imageBase, nint historyTable);

    private readonly nint page;
    private readonly int pageSize;
    private readonly int dataEnd;
    private readonly int residentCount;
    private int cursor;
    private readonly List<RuntimeFunction> entries = new();

    public UnwindRegistrar(nint page, int pageSize, int dataStart, nint registration = 0, int registeredCount = 0)
    {
        this.page = page;
        this.pageSize = pageSize;
        this.cursor = dataStart;
        this.dataEnd = pageSize;
        this.Handle = registration;
        this.residentCount = registeredCount;
    }

    public nint Handle { get; private set; }

    public int Count => this.entries.Count;

    /// <param name="begin">Start of the covered code; <paramref name="own"/> offsets are relative to it.</param>
    /// <param name="own">The stub's own prolog: (offset after the instruction, UWOP_PUSH_NONVOL or UWOP_ALLOC_SMALL, info).</param>
    /// <param name="parentSite">Patched address inside the game function whose frame the stub runs in, or 0.</param>
    public string? Add(nint begin, int length, (byte Offset, byte Op, byte Info)[] own, nint parentSite)
    {
        var slots = new List<ushort>();
        byte prolog = 0;
        int ownBytes = 0;
        var sorted = own.ToArray();
        Array.Sort(sorted, (a, b) => b.Offset.CompareTo(a.Offset));
        foreach (var (off, op, info) in sorted)
        {
            if (op == 0) ownBytes += 8;
            else if (op == 2) ownBytes += (info + 1) * 8;
            else return $"unsupported own unwind op {op}";
            prolog = Math.Max(prolog, off);
            slots.Add((ushort)(off | ((op | (info << 4)) << 8)));
        }

        int frameReg = 0, frameOff = 0;
        if (parentSite != 0)
        {
            RuntimeFunction* fn = RtlLookupFunctionEntry((ulong)parentSite, out ulong imageBase, 0);
            if (fn == null) return "no unwind entry for the patched site";
            ulong siteOffset = (ulong)parentSite - (imageBase + fn->Begin);
            byte* primaryInfo = (byte*)(imageBase + fn->UnwindData);
            if ((primaryInfo[0] & 7) is not (1 or 2)) return $"unwind version {primaryInfo[0] & 7}";
            if (siteOffset < primaryInfo[1]) return "patched site lies inside the parent prolog";
            int walk = 0;
            for (RuntimeFunction* c = fn; c != null && frameReg == 0 && walk++ <= 8;)
            {
                byte* ci = (byte*)(imageBase + c->UnwindData);
                frameReg = ci[3] & 0xF;
                frameOff = ci[3] >> 4;
                c = (ci[0] >> 3 & UnwFlagChainInfo) != 0 ? (RuntimeFunction*)(ci + 4 + ((ci[2] + 1) & ~1) * 2) : null;
            }

            // Without a frame register the parent's save slots are found relative to the stack pointer at the
            // faulting pc, which is lower by the stub's own frame.
            int adjust = frameReg == 0 ? ownBytes : 0;
            if (adjust % 16 != 0) return "own frame is not a multiple of 16 bytes";

            for (int depth = 0; fn != null; depth++)
            {
                if (depth > 8) return "unwind chain too deep";
                byte* info = (byte*)(imageBase + fn->UnwindData);
                int version = info[0] & 7, flags = info[0] >> 3, count = info[2];
                if (version is not (1 or 2)) return $"unwind version {version}";
                if ((info[3] & 0xF) != 0 && ((info[3] & 0xF) != frameReg || info[3] >> 4 != frameOff)) return "conflicting frame registers";

                ushort* codes = (ushort*)(info + 4);
                for (int i = 0; i < count;)
                {
                    int op = (codes[i] >> 8) & 0xF, opInfo = codes[i] >> 12;
                    int n = op switch
                    {
                        0 or 2 or 3 => 1,
                        1 => opInfo == 0 ? 2 : 3,
                        4 or 8 => 2,
                        5 or 9 => 3,
                        _ => -1,
                    };
                    if (n < 0) return $"unsupported parent unwind op {op}";
                    if (i + n > count) return "truncated parent unwind codes";
                    slots.Add((ushort)(codes[i] & 0xFF00)); // already executed: code offset 0
                    switch (op)
                    {
                        case 4 or 8:
                            int scaled = codes[i + 1] + adjust / (op == 4 ? 8 : 16);
                            if (scaled > 0xFFFF) return "parent save slot out of range";
                            slots.Add((ushort)scaled);
                            break;
                        case 5 or 9:
                            uint far = (uint)(codes[i + 1] | (codes[i + 2] << 16)) + (uint)adjust;
                            slots.Add((ushort)far);
                            slots.Add((ushort)(far >> 16));
                            break;
                        default:
                            for (int k = 1; k < n; k++) slots.Add(codes[i + k]);
                            break;
                    }
                    i += n;
                }

                fn = (flags & UnwFlagChainInfo) != 0 ? (RuntimeFunction*)(info + 4 + ((count + 1) & ~1) * 2) : null;
            }
        }

        if (slots.Count > 255) return "too many unwind codes";
        int size = 4 + ((slots.Count + 1) & ~1) * 2;
        int at = (this.cursor + 3) & ~3;
        if (at + size > this.dataEnd - (this.entries.Count + 1) * sizeof(RuntimeFunction) - 64) return "unwind data area full";

        // A resident record is still visible to Windows. Regenerate into a
        // temporary buffer and compare it without modifying the live table.
        byte* dst = stackalloc byte[size];
        dst[0] = 1;
        dst[1] = prolog;
        dst[2] = (byte)slots.Count;
        dst[3] = (byte)(frameReg | (frameOff << 4));
        for (int i = 0; i < slots.Count; i++) ((ushort*)(dst + 4))[i] = slots[i];
        if ((slots.Count & 1) != 0) ((ushort*)(dst + 4))[slots.Count] = 0;
        var record = new ReadOnlySpan<byte>(dst, size);
        var live = new Span<byte>((void*)(this.page + at), size);
        if (this.Handle == 0) record.CopyTo(live);
        else if (!record.SequenceEqual(live)) throw new InvalidOperationException("resident unwind record differs");
        this.cursor = at + size;

        this.entries.Add(new RuntimeFunction
        {
            Begin = (uint)(begin - this.page),
            End = (uint)(begin - this.page + length),
            UnwindData = (uint)at,
        });
        return null;
    }

    /// <summary>Publishes the table. Entries must not overlap; they are sorted here.</summary>
    public string? Register()
    {
        if (this.entries.Count == 0) return null;
        this.entries.Sort((a, b) => a.Begin.CompareTo(b.Begin));
        for (int i = 1; i < this.entries.Count; i++)
            if (this.entries[i].Begin < this.entries[i - 1].End) return "overlapping unwind entries";

        int tableAt = (this.pageSize - this.entries.Count * sizeof(RuntimeFunction)) & ~7;
        if (tableAt < this.cursor) return "unwind table does not fit";
        var table = (RuntimeFunction*)(this.page + tableAt);
        if (this.Handle != 0)
        {
            if (this.entries.Count != residentCount) throw new InvalidOperationException("resident unwind count differs");
            for (int i = 0; i < this.entries.Count; i++)
            {
                var entry = this.entries[i];
                if (table[i].Begin != entry.Begin || table[i].End != entry.End || table[i].UnwindData != entry.UnwindData ||
                    RtlLookupFunctionEntry((ulong)this.page + entry.Begin, out ulong image, 0) != table + i ||
                    image != (ulong)this.page)
                    throw new InvalidOperationException("resident unwind table differs");
            }
            return null;
        }
        for (int i = 0; i < this.entries.Count; i++) table[i] = this.entries[i];

        int status = RtlAddGrowableFunctionTable(out nint handle, (nint)table, (uint)this.entries.Count, (uint)this.entries.Count, (nuint)this.page, (nuint)(this.page + this.pageSize));
        if (status != 0) return $"RtlAddGrowableFunctionTable 0x{status:X8}";
        this.Handle = handle;
        return null;
    }

    public void Unregister()
    {
        if (this.Handle == 0) return;
        RtlDeleteGrowableFunctionTable(this.Handle);
        this.Handle = 0;
    }
}
