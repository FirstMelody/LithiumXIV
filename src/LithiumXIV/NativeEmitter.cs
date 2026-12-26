using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;

namespace LithiumXIV;

/// <summary>
/// Minimal, self-contained x86-64 machine code emitter with automatic label fixups
/// so branch displacements are never hand-calculated.
/// </summary>
internal sealed class Asm64
{
    private readonly List<byte> code = new(256);
    private readonly Dictionary<string, int> labels = new();
    private readonly List<(int PatchOffset, string Label)> fixups = new();

    public int Position => this.code.Count;

    public void Label(string name) => this.labels[name] = this.code.Count;

    public void Emit(params byte[] bytes) => this.code.AddRange(bytes);

    public void EmitU32(uint v)
    {
        this.code.Add((byte)(v & 0xFF));
        this.code.Add((byte)((v >> 8) & 0xFF));
        this.code.Add((byte)((v >> 16) & 0xFF));
        this.code.Add((byte)((v >> 24) & 0xFF));
    }

    public void EmitU64(ulong v)
    {
        this.EmitU32((uint)(v & 0xFFFFFFFF));
        this.EmitU32((uint)(v >> 32));
    }

    public void MovImm64(byte regCode, ulong val)
    {
        // regCode: 0=rax,1=rcx,2=rdx,3=rbx,4=rsp,5=rbp,6=rsi,7=rdi, 8..15=r8..r15
        byte rex = (byte)(0x48 | ((regCode >> 3) & 1));
        byte op = (byte)(0xB8 | (regCode & 7));
        this.Emit(rex, op);
        this.EmitU64(val);
    }

    /// <summary>jmp qword ptr [rip+0]; dq target  -- clobbers NO register.</summary>
    public void JmpAbs(ulong target)
    {
        this.Emit(0xFF, 0x25, 0x00, 0x00, 0x00, 0x00);
        this.EmitU64(target);
    }

    public void JmpRel32(string label)
    {
        this.Emit(0xE9);
        this.fixups.Add((this.code.Count, label));
        this.EmitU32(0);
    }

    public void JccRel32(byte cc, string label)
    {
        // 0F 8x rel32: 0x84=je, 0x85=jne, 0x86=jbe, 0x83=jae, 0x8E=jle, 0x8D=jge, 0x82=jb
        this.Emit(0x0F, cc);
        this.fixups.Add((this.code.Count, label));
        this.EmitU32(0);
    }

    public byte[] FinalizeBytes()
    {
        var arr = this.code.ToArray();
        foreach (var (off, name) in this.fixups)
        {
            if (!this.labels.TryGetValue(name, out int target))
                throw new InvalidOperationException($"Undefined label: {name}");

            int rel = target - (off + 4);
            arr[off + 0] = (byte)(rel & 0xFF);
            arr[off + 1] = (byte)((rel >> 8) & 0xFF);
            arr[off + 2] = (byte)((rel >> 16) & 0xFF);
            arr[off + 3] = (byte)((rel >> 24) & 0xFF);
        }
        return arr;
    }
}

internal static unsafe class NativeMem
{
    public const uint MEM_COMMIT = 0x1000;
    public const uint MEM_RESERVE = 0x2000;
    public const uint MEM_RELEASE = 0x8000;
    public const uint MEM_FREE = 0x10000;
    public const uint PAGE_READWRITE = 0x04;
    public const uint PAGE_EXECUTE_READWRITE = 0x40;

    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public nint BaseAddress;
        public nint AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public nuint RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern nint VirtualAlloc(nint lpAddress, nuint dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualFree(nint lpAddress, nuint dwSize, uint dwFreeType);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualProtect(nint lpAddress, nuint dwSize, uint flNewProtect, out uint lpflOldProtect);

    [DllImport("kernel32.dll")]
    public static extern nuint VirtualQuery(nint lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, nuint dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FlushInstructionCache(nint hProcess, nint lpBaseAddress, nuint dwSize);

    [DllImport("kernel32.dll")]
    public static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll")]
    public static extern void EnterCriticalSection(nint lpCriticalSection);

    [DllImport("kernel32.dll")]
    public static extern void LeaveCriticalSection(nint lpCriticalSection);

    private static long AlignUp(long v, long a) => (v + a - 1) & ~(a - 1);

    private static long AlignDown(long v, long a) => v & ~(a - 1);

    /// <summary>
    /// Allocates <paramref name="size"/> bytes so that EVERY address in [imageLow, imageHigh) can reach
    /// the block with a signed 32-bit relative jump/call. Returns 0 on failure.
    /// </summary>
    public static nint AllocNear(nint imageLow, nint imageHigh, nuint size, uint protect)
    {
        const long Gran = 0x10000;
        const long MaxReach = 0x7FE00000; // stay well inside +-2 GiB
        if (size == 0 || size > MaxReach) return 0;
        long lo = (long)imageHigh - MaxReach;
        long hi = (long)imageLow + MaxReach - (long)size;
        nuint mbiSize = (nuint)sizeof(MEMORY_BASIC_INFORMATION);

        // 1) search upward from the end of the image
        long a = AlignUp((long)imageHigh, Gran);
        while (a < hi)
        {
            if (VirtualQuery((nint)a, out var mbi, mbiSize) == 0) break;
            long regStart = (long)mbi.BaseAddress;
            long regEnd = regStart + (long)mbi.RegionSize;
            if (mbi.State == MEM_FREE)
            {
                long cand = AlignUp(Math.Max(a, regStart), Gran);
                if (cand <= hi && cand + (long)size <= regEnd)
                {
                    nint p = VirtualAlloc((nint)cand, size, MEM_COMMIT | MEM_RESERVE, protect);
                    if (p != 0) return p;
                }
            }
            if (regEnd <= a) break;
            a = regEnd;
        }

        // 2) search downward from the start of the image
        return AllocBelow(imageLow, lo, size, protect);
    }

    internal static nint AllocBelow(nint imageLow, long lo, nuint size, uint protect)
    {
        const long Gran = 0x10000;
        if (size == 0) return 0;
        // VirtualQuery describes the pages FROM the queried page upward.
        // Query a possible allocation start, not the last byte of a gap.
        long a = AlignDown((long)imageLow - (long)size, Gran);
        while (a >= lo && a >= Gran)
        {
            if (VirtualQuery((nint)a, out var mbi, (nuint)sizeof(MEMORY_BASIC_INFORMATION)) == 0) break;
            if (mbi.State == MEM_FREE && mbi.RegionSize >= size)
            {
                nint p = VirtualAlloc((nint)a, size, MEM_COMMIT | MEM_RESERVE, protect);
                if (p != 0) return p;
            }
            long baseAddress = (long)mbi.AllocationBase;
            a = baseAddress > 0 && baseAddress <= a
                ? AlignDown(baseAddress - (long)size, Gran) : a - Gran;
        }

        return 0;
    }

    public static void CopyToExec(nint dst, byte[] code)
    {
        Marshal.Copy(code, 0, dst, code.Length);
        FlushInstructionCache(GetCurrentProcess(), dst, (nuint)code.Length);
    }

    /// <summary>
    /// One aligned compare-exchange. A five-byte redirect crossing a qword
    /// requires explicit opt-in with the registered Exchange16 helper.
    /// Callers must ensure no other instruction starts inside the write span.
    /// </summary>
    public static bool TryAtomicPatch(nint target, byte[] newBytes, byte[]? expectCurrent, out byte[] oldBytes,
        nint exchange16 = 0)
    {
        oldBytes = Array.Empty<byte>();
        int len = newBytes.Length;
        nint aligned = (nint)((long)target & ~7L);
        int off = (int)((long)target - (long)aligned);
        if (len == 0) return false;

        if (expectCurrent != null && expectCurrent.Length != len) return false;
        if (off + len > 8)
        {
            if (len != 5 || exchange16 == 0 || expectCurrent == null || (target & 15) + len > 16)
                return false;
            return TryWideRedirect(target, newBytes, expectCurrent, exchange16, out oldBytes);
        }
        var cur = new byte[len];

        if (!VirtualProtect(aligned, 8, PAGE_EXECUTE_READWRITE, out uint oldProt))
            return false;
        try
        {
            long* p = (long*)aligned;
            while (true)
            {
                long before = Volatile.Read(ref *p);
                long after = before;
                for (int i = 0; i < len; i++)
                {
                    int shift = (off + i) * 8;
                    cur[i] = (byte)(before >> shift);
                    if (expectCurrent != null && cur[i] != expectCurrent[i]) return false;
                    after = (after & ~(0xFFL << shift)) | ((long)newBytes[i] << shift);
                }
                if (Interlocked.CompareExchange(ref *p, after, before) == before) break;
            }
            oldBytes = cur;
            FlushInstructionCache(GetCurrentProcess(), target, (nuint)len);
            return true;
        }
        finally
        {
            VirtualProtect(aligned, 8, oldProt, out _);
        }
    }

    private static bool TryWideRedirect(nint target, byte[] bytes, byte[] expected, nint exchange16,
        out byte[] oldBytes)
    {
        oldBytes = Array.Empty<byte>();
        nint aligned = target & ~(nint)15;
        int offset = (int)(target - aligned);
        byte* before = stackalloc byte[16];
        byte* after = stackalloc byte[16];
        var original = new byte[bytes.Length];
        if (!VirtualProtect(aligned, 16, PAGE_EXECUTE_READWRITE, out uint oldProt)) return false;
        try
        {
            // A conflict anywhere in the aligned span aborts this attempt.
            new ReadOnlySpan<byte>((void*)aligned, 16).CopyTo(new Span<byte>(before, 16));
            new ReadOnlySpan<byte>(before + offset, bytes.Length).CopyTo(original);
            if (!original.AsSpan().SequenceEqual(expected)) return false;
            new ReadOnlySpan<byte>(before, 16).CopyTo(new Span<byte>(after, 16));
            bytes.CopyTo(new Span<byte>(after + offset, bytes.Length));
            var exchange = (delegate* unmanaged<nint, byte*, byte*, int>)exchange16;
            if (exchange(aligned, before, after) == 0) return false;
            oldBytes = original;
            FlushInstructionCache(GetCurrentProcess(), target, (nuint)bytes.Length);
            return true;
        }
        finally
        {
            VirtualProtect(aligned, 16, oldProt, out _);
        }
    }

    public static bool VerifyBytes(nint addr, byte[] expected)
    {
        byte* p = (byte*)addr;
        for (int i = 0; i < expected.Length; i++)
        {
            if (p[i] != expected[i]) return false;
        }
        return true;
    }

    public static byte[] MakeJmpRel32(nint site, nint dest, out bool inRange)
    {
        long rel = (long)dest - ((long)site + 5);
        inRange = rel >= int.MinValue && rel <= int.MaxValue;
        var b = new byte[5];
        b[0] = 0xE9;
        BitConverter.GetBytes((int)rel).CopyTo(b, 1);
        return b;
    }

    /// <summary>Replays the verified position-independent instructions, then jumps back to the original function.</summary>
    public static byte[] BuildTrampolineBytes(nint targetFunc, ReadOnlySpan<byte> original)
    {
        int stolenLen = original.Length;
        var t = new byte[stolenLen + 14];
        original.CopyTo(t);
        t[stolenLen + 0] = 0xFF;
        t[stolenLen + 1] = 0x25;
        BitConverter.GetBytes((ulong)(targetFunc + stolenLen)).CopyTo(t, stolenLen + 6);
        return t;
    }
}
