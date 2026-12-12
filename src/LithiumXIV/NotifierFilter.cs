using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;

namespace LithiumXIV;

// Caller owns the game notifier lock and the two non-overlapping arrays.
// No cache or native pointer survives the callback.
internal static unsafe class NotifierFilter
{
    // Known Notifier vfuncs (verified 100% of 19,092 nodes)
    private const uint RvaNoopVf1          = 0x01F1740; // ret 0
    private const uint RvaNoopVf2          = 0x01F1750; // ret 0
    private const uint RvaBuf1Vf1          = 0x021DF20; // flags @ +0x1C (& 0x11)
    private const uint RvaBuf1Vf2          = 0x021DFB0;
    private const uint RvaBuf2Vf1          = 0x021EDC0; // flags @ +0x20 (& 0x11 && !0x40)
    private const uint RvaBuf2Vf2          = 0x021EE50;
    private const uint RvaBuf3Vf1          = 0x021E690; // flags @ +0x1C (& 0x11)
    private const uint RvaBuf3Vf2          = 0x021E720;
    private const uint RvaTexVf1           = 0x021A4E0; // flags @ +0x3C (& 0x100010 == 0x100010)
    private const uint RvaTexVf2           = 0x021A5F0; // flags @ +0x3C (& 0x100010 == 0x100010 || & 0x2000 != 0)

    internal const int VisitLimit = 200000;
    internal readonly record struct Counts(int Total, int First, int Second);

    // Original 2.5.9 traversal, also the A/B control.
    internal static Counts Legacy(ulong baseAddr, byte* node, ulong* arr1, ulong* arr2, int capacity)
    {
        ulong noop1 = baseAddr + RvaNoopVf1;
        ulong noop2 = baseAddr + RvaNoopVf2;
        ulong buf1Vf1 = baseAddr + RvaBuf1Vf1, buf1Vf2 = baseAddr + RvaBuf1Vf2;
        ulong buf2Vf1 = baseAddr + RvaBuf2Vf1, buf2Vf2 = baseAddr + RvaBuf2Vf2;
        ulong buf3Vf1 = baseAddr + RvaBuf3Vf1, buf3Vf2 = baseAddr + RvaBuf3Vf2;
        ulong texVf1  = baseAddr + RvaTexVf1,  texVf2  = baseAddr + RvaTexVf2;

        int c1 = 0, c2 = 0, total = 0;
        bool overflow1 = false, overflow2 = false;

        while (node != null && total < VisitLimit)
        {
            total++;
            ulong* vt = *(ulong**)node;
            if (vt != null)
            {
                ulong vf1 = vt[1];
                ulong vf2 = vt[2];

                // Loop1 (vfunc[2]) filter
                bool active1 = true;
                if (vf2 == noop2) active1 = false;
                else if (vf2 == buf1Vf2 || vf2 == buf3Vf2) active1 = ((*(uint*)(node + 0x1C)) & 0x11u) != 0;
                else if (vf2 == buf2Vf2) { uint fl = *(uint*)(node + 0x20); active1 = (fl & 0x11u) != 0 && (fl & 0x40u) == 0; }
                else if (vf2 == texVf2)  { uint fl = *(uint*)(node + 0x3C); active1 = ((fl & 0x100010u) == 0x100010u) || ((fl & 0x2000u) != 0); }

                if (active1)
                {
                    if (c1 < capacity) arr1[c1++] = (ulong)node;
                    else overflow1 = true;
                }

                // Loop2 (vfunc[1]) filter
                bool active2 = true;
                if (vf1 == noop1) active2 = false;
                else if (vf1 == buf1Vf1 || vf1 == buf3Vf1) active2 = ((*(uint*)(node + 0x1C)) & 0x11u) != 0;
                else if (vf1 == buf2Vf1) { uint fl = *(uint*)(node + 0x20); active2 = (fl & 0x11u) != 0 && (fl & 0x40u) == 0; }
                else if (vf1 == texVf1)  { uint fl = *(uint*)(node + 0x3C); active2 = (fl & 0x100010u) == 0x100010u; }

                if (active2)
                {
                    if (c2 < capacity) arr2[c2++] = (ulong)node;
                    else overflow2 = true;
                }
            }

            node = *(byte**)(node + 0x10);
        }

        return new(total, overflow1 || node != null ? -1 : c1, overflow2 || node != null ? -1 : c2);
    }

    // Only combine *exact* pairs. This reads the same two pointer-sized entries
    // as Legacy, using an unaligned load, without touching a third entry.
    internal static Counts Paired(ulong baseAddr, byte* node, ulong* arr1, ulong* arr2, int capacity)
    {
        var noop = Vector128.Create(baseAddr + RvaNoopVf1, baseAddr + RvaNoopVf2);
        var buf1 = Vector128.Create(baseAddr + RvaBuf1Vf1, baseAddr + RvaBuf1Vf2);
        var buf2 = Vector128.Create(baseAddr + RvaBuf2Vf1, baseAddr + RvaBuf2Vf2);
        var buf3 = Vector128.Create(baseAddr + RvaBuf3Vf1, baseAddr + RvaBuf3Vf2);
        var tex = Vector128.Create(baseAddr + RvaTexVf1, baseAddr + RvaTexVf2);
        int c1 = 0, c2 = 0, total = 0;
        while (node != null && total < VisitLimit)
        {
            total++;
            byte* current = node;
            node = *(byte**)(current + 0x10);
            ulong* vt = *(ulong**)current;
            if (vt == null) continue;
            var pair = Vector128.Load(vt + 1);
            if (pair == noop) continue;

            int mask;
            if (pair == tex)
            {
                uint flags = *(uint*)(current + 0x3C);
                mask = (flags & 0x100010u) == 0x100010u ? 3 : (flags & 0x2000u) != 0 ? 1 : 0;
            }
            else if (pair == buf1 || pair == buf3)
            {
                mask = (*(uint*)(current + 0x1C) & 0x11u) != 0 ? 3 : 0;
            }
            else if (pair == buf2)
            {
                uint flags = *(uint*)(current + 0x20);
                mask = (flags & 0x11u) != 0 && (flags & 0x40u) == 0 ? 3 : 0;
            }
            else
            {
                mask = Mixed(baseAddr, current, pair.GetElement(0), pair.GetElement(1));
            }

            // Count even past capacity, but never publish a truncated array.
            if ((mask & 1) != 0)
            {
                if (c1 < capacity) arr1[c1] = (ulong)current;
                c1++;
            }
            if ((mask & 2) != 0)
            {
                if (c2 < capacity) arr2[c2] = (ulong)current;
                c2++;
            }
        }
        return new(total, c1 > capacity || node != null ? -1 : c1, c2 > capacity || node != null ? -1 : c2);
    }

    // Preserve independent slot semantics for subclasses and unknown vfuncs.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int Mixed(ulong b, byte* p, ulong vf1, ulong vf2)
    {
        int mask = 0;
        if (vf2 != b + RvaNoopVf2)
        {
            if (vf2 == b + RvaBuf1Vf2 || vf2 == b + RvaBuf3Vf2)
                mask = (*(uint*)(p + 0x1C) & 0x11u) != 0 ? 1 : 0;
            else if (vf2 == b + RvaBuf2Vf2)
            {
                uint f = *(uint*)(p + 0x20);
                mask = (f & 0x11u) != 0 && (f & 0x40u) == 0 ? 1 : 0;
            }
            else if (vf2 == b + RvaTexVf2)
            {
                uint f = *(uint*)(p + 0x3C);
                mask = (f & 0x100010u) == 0x100010u || (f & 0x2000u) != 0 ? 1 : 0;
            }
            else mask = 1;
        }
        if (vf1 != b + RvaNoopVf1)
        {
            if (vf1 == b + RvaBuf1Vf1 || vf1 == b + RvaBuf3Vf1)
                mask |= (*(uint*)(p + 0x1C) & 0x11u) != 0 ? 2 : 0;
            else if (vf1 == b + RvaBuf2Vf1)
            {
                uint f = *(uint*)(p + 0x20);
                mask |= (f & 0x11u) != 0 && (f & 0x40u) == 0 ? 2 : 0;
            }
            else if (vf1 == b + RvaTexVf1)
                mask |= (*(uint*)(p + 0x3C) & 0x100010u) == 0x100010u ? 2 : 0;
            else mask |= 2;
        }
        return mask;
    }
}
