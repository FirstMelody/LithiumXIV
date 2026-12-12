using LithiumXIV;
using System.Reflection.PortableExecutable;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Runtime.InteropServices;

internal static unsafe partial class Program
{
    [DllImport("kernel32.dll")]
    private static extern bool RtlDeleteFunctionTable(nint table);

    private static void Verify253Frames(PEReader pe, nint m)
    {
        // Read only metadata. No execution of the client image or imports.
        var header = pe.PEHeaders.PEHeader!;
        var dir = header.ExceptionTableDirectory;
        var image = Alloc(header.SizeOfImage);
        foreach (var sec in pe.PEHeaders.SectionHeaders)
        {
            if (sec.Name is not (".rdata" or ".pdata" or ".xdata")) continue;
            var bytes = pe.GetSectionData(sec.VirtualAddress).GetContent().ToArray();
            Marshal.Copy(bytes, 0, image + sec.VirtualAddress, bytes.Length);
        }
        var table = image + dir.RelativeVirtualAddress;
        if (!RtlAddFunctionTable(table, (uint)dir.Size / 12, (ulong)image)) throw new Exception("client .pdata");
        var reg = new UnwindRegistrar(m, 0x10000, 0xa000);
        try
        {
            var none = Array.Empty<(byte, byte, byte)>();
            int split = GeneratedStubs.Pose_Split;
            string? error = reg.Add(m + 0x3000, GeneratedStubs.Single.Length, none, image + 0x618fa)
                ?? reg.Add(m + 0x8000, split, none, image + 0x1efced0)
                ?? reg.Add(m + 0x8000 + split, GeneratedStubs.Pose.Length - split, none, image + 0x1efcee0)
                ?? reg.Add(m+0x5000,GeneratedStubs.Sample.Length,none,image+0x25d5d1)
                ?? reg.Add(m+0x5200,GeneratedStubs.Gather.Length,none,image+0x23bc48)
                ?? reg.Register();
            if (error != null) throw new Exception(error);
            ExpectFrame("single real client", m + 0x3020, 20, new[] { (R_RSI, 10), (R_RBP, 16), (R_RDI, 11), (R_RBX, 12) }, 13);
            ExpectFrame("pose before XMM save", m + 0x8004, 8, new[] { (R_RBX, 2) }, 3);
            ExpectFrame("pose after XMM save", m + 0x8000 + split + 12, 8, new[] { (R_RBX, 2) }, 3);
        }
        finally
        {
            reg.Unregister();
            RtlDeleteFunctionTable(table);
            NativeMem.VirtualFree(image, 0, NativeMem.MEM_RELEASE);
        }
    }

    private static void Run253()
    {
        var exe = Environment.GetEnvironmentVariable("FOPT_GAME_EXE");
        if (string.IsNullOrWhiteSpace(exe))
        {
            Console.WriteLine("[SKIP] Client image tests require FOPT_GAME_EXE. Running standalone regression tests.");
            return;
        }
        using var stream = File.OpenRead(exe);
        using var pe = new PEReader(stream);
        byte[] Body(int rva, int size, string hash)
        {
            var b = pe.GetSectionData(rva).GetContent(0, size).ToArray();
            if (!SHA256.HashData(b).AsSpan().SequenceEqual(Convert.FromHexString(hash))) throw new InvalidDataException("Unsupported client");
            return b;
        }
        Test254(Body);
        Test259(Body);
        nint m = NativeMem.VirtualAlloc(0, 0x10000, 0x3000, 0x40);
        if (m == 0) throw new OutOfMemoryException();
        int* cfg = (int*)(m + 0xf000);
        var jobs = Body(0x618fa, 0xd5, "1feff34611e537f01acfb84eabee34660e9e0ebd4163e9122dec0c48874c9786");
        var pose = Body(0x1efceb0, 0x1b6, "cf7d63c5a6d3bd7efe1dfcb36f4cbed91002b070a0d02568f2a9f1dcb077d76e");
        void Redirect(nint addr, nint dest, byte[] expected)
        {
            var j = NativeMem.MakeJmpRel32(addr, dest, out bool ok);
            if (!ok || !NativeMem.TryAtomicPatch(addr, j, expected, out _)) throw new Exception("install");
        }
        void Restore(nint addr, nint dest, byte[] expected)
        {
            var j = NativeMem.MakeJmpRel32(addr, dest, out _);
            Check("253 atomic restoration", NativeMem.TryAtomicPatch(addr, expected, j, out _) && NativeMem.VerifyBytes(addr, expected));
        }
        // Recreate just the scheduling branch with a normal ABI wrapper and a recording SetEvent.
        nint a = m + 0x10fa, b = m + 0x20fa;
        foreach (nint entry in new[] { a, b })
        {
            byte[] pre = Hex("53 55 56 57 48 83 EC 28 48 89 CB");
            NativeMem.CopyToExec(entry - pre.Length, pre);
            NativeMem.CopyToExec(entry, jobs);
            NativeMem.CopyToExec(entry + 0x80, Hex("48 83 C4 28 5F 5E 5D 5B C3"));
            foreach (int off in new[] { 0x73, 0xcd }) *(int*)(entry + off + 2) = (int)(m + 0x4000 - entry - off - 6);
        }
        *(nint*)(m + 0x4000) = m + 0x4100;
        NativeMem.CopyToExec(m + 0x4100, Hex("FF 01 C3"));
        NativeMem.CopyToExec(m + 0x3000, StubBuilders.Single((ulong)cfg, (ulong)(b - 0x618fa)));
        Redirect(b, m + 0x3000, jobs[..5]);
        var q = (byte*)(m + 0x5000);
        var list = (nint*)(q + 0x40);
        *(nint**)(q + 8) = list;
        for (int i = 0; i < 16; i++)
        {
            list[i] = (nint)(q + 0x100 + i * 128);
            *(nint*)(list[i] + 0x40) = list[i] + 0x50;
        }
        var random = new Random(253);
        bool correct = true;
        for (int t = 0; t < 5000; t++)
        {
            *cfg = t % 2; *(int*)(q + 16) = t % 17;
            for (int i = 0; i < 16; i++)
            {
                *(int*)(list[i] + 0x38) = random.Next(3);
                *(byte*)(list[i] + 0x35) = (byte)(random.Next(6) == 0 ? 1 : 0);
                *(int*)(list[i] + 0x50) = 0;
            }
            var bytes = new Span<byte>(q + 0x100, 2048);
            var init = bytes.ToArray();
            ((delegate* unmanaged<byte*, void>)(a - 11))(q);
            var expected = bytes.ToArray();
            init.CopyTo(bytes);
            ((delegate* unmanaged<byte*, void>)(b - 11))(q);
            if (!bytes.SequenceEqual(expected)) { correct = false; Console.WriteLine($"schedule mismatch {t}"); break; }
        }
        Check("253 single: 5000 worker states, disabled workers, signal counts, fallback", correct);
        *cfg = 1; *(int*)(q + 16) = 6;
        for (int i = 0; i < 6; i++) *(byte*)(list[i] + 0x35) = 0;
        double JobTime(nint entry, int sleep)
        {
            long start = Stopwatch.GetTimestamp();
            for (int n = 0; n < 150000; n++)
            {
                for (int i = 0; i < 6; i++) *(int*)(list[i] + 0x38) = i == sleep ? 0 : 2;
                ((delegate* unmanaged<byte*, void>)(entry - 11))(q);
            }
            return Stopwatch.GetElapsedTime(start).TotalNanoseconds / 150000;
        }
        void Bench(string name, Func<bool, double> measure)
        {
            var x = new List<double>(); var y = new List<double>();
            for (int i = 0; i < 10; i++)
            {
                bool first = i % 2 == 0;
                var u = measure(first); var v = measure(!first);
                if (i >= 1) { x.Add(first ? v : u); y.Add(first ? u : v); }
            }
            x.Sort(); y.Sort(); Console.WriteLine($"BENCH {name} baseline={x[4]:F2} new={y[4]:F2} ns ratio={y[4] / x[4]:F3}");
        }
        foreach (int sleep in new[] { 0, 5, -1 }) Bench($"single sleeper={sleep}", fast => JobTime(fast ? b : a, sleep));
        // Replace the recording sink with the OS event API for repeated worker handoffs.
        *(nint*)(m + 0x4000) = *(nint*)(G + 0x108);
        using (var wake = new AutoResetEvent(false))
        using (var parked = new AutoResetEvent(false))
        {
            *(nint*)(list[5] + 0x40) = wake.SafeWaitHandle.DangerousGetHandle();
            bool healthy = true;
            var worker = new Thread(() =>
            {
                for (int i = 0; i < 2000; i++)
                {
                    Interlocked.Exchange(ref *(int*)(list[5] + 0x38), 0);
                    parked.Set();
                    if (!wake.WaitOne(2000) || Volatile.Read(ref *(int*)(list[5] + 0x38)) != 1) { healthy = false; break; }
                }
            })
            { IsBackground = true };
            worker.Start();
            for (int i = 0; i < 2000; i++)
            {
                if (!parked.WaitOne(2000)) { healthy = false; break; }
                *cfg = i % 2;
                ((delegate* unmanaged<byte*, void>)(b - 11))(q);
            }
            if (!worker.Join(3000)) throw new TimeoutException("worker");
            Check("253 single: 2000 real auto-reset event handoffs with mode toggles", healthy);
        }
        Restore(b, m + 0x3000, jobs[..5]);
        if (!System.Runtime.Intrinsics.X86.Avx.IsSupported) return;
        nint orig = m + 0x6000, fast = m + 0x7000;
        NativeMem.CopyToExec(m + 0x9000, Convert.FromHexString("0000003F0000003F0000003F0000003F"));
        foreach (nint entry in new[] { orig, fast })
        {
            NativeMem.CopyToExec(entry, pose);
            *(int*)(entry + 0xc4) = (int)(m + 0x9000 - entry - 0xc8);
        }
        NativeMem.CopyToExec(m + 0x8000, StubBuilders.Pose((ulong)cfg, (ulong)(fast - 0x1efceb0)));
        Verify253Frames(pe, m);
        Redirect(fast + 0x20, m + 0x8000, pose[0x20..0x25]);
        var state = (byte*)Alloc(0x20000);
        var sk = state + 128; *(byte**)state = sk;
        short* parents = (short*)(state + 256); *(short**)(sk + 24) = parents;
        int* flags = (int*)(state + 2048); *(int**)(state + 40) = flags;
        float* local = (float*)(state + 4096); *(float**)(state + 8) = local;
        byte* model = state + 0x10000; *(byte**)(state + 24) = model;
        void Execute(nint entry) => ((delegate* unmanaged<byte*, void>)entry)(state);
        correct = true;
        for (int t = 0; t < 1000; t++)
        {
            int count = t % 513; *(int*)(sk + 48) = count;
            *cfg = t % 4 == 0 ? 0 : 1;
            for (int i = 0; i < count; i++)
            {
                parents[i] = (short)(i == 0 || random.Next(8) == 0 ? -1 : random.Next(i));
                flags[i] = random.Next(16);
                for (int j = 0; j < 12; j++) local[12 * i + j] = random.NextSingle() * 2 - 1;
            }
            var dst = new Span<byte>(model, 513 * 48);
            dst.Fill(0x3f);
            var fl = new Span<int>(flags, 512); var init = fl.ToArray();
            state[56] = 0; Execute(orig); var expect = dst.ToArray(); var ef = fl.ToArray();
            dst.Fill(0x3f); init.CopyTo(fl); state[56] = 0; Execute(fast);
            if (state[56] != 1 || !dst.SequenceEqual(expect) || !fl.SequenceEqual(ef)) { correct = false; Console.WriteLine($"pose mismatch {t}"); break; }
            Execute(fast); correct &= dst.SequenceEqual(expect);
        }
        Check("253 pose: 1000 randomized rigs, bit-exact transforms, flags, repeated sync", correct);
        *cfg = 1; *(int*)(sk + 48) = 160;
        for (int i = 0; i < 160; i++) parents[i] = (short)((i + 1) / 2 - 1);
        double PoseTime(nint entry, int every)
        {
            long start = Stopwatch.GetTimestamp();
            for (int n = 0; n < 15000; n++)
            {
                state[56] = 0;
                for (int i = 0; i < 160; i += every) flags[i] = 2;
                Execute(entry);
            }
            return Stopwatch.GetElapsedTime(start).TotalNanoseconds / 15000;
        }
        foreach (int every in new[] { 1, 4, 16 }) Bench($"pose stride={every}", use => PoseTime(use ? fast : orig, every));
        Restore(fast + 0x20, m + 0x8000, pose[0x20..0x25]);
        NativeMem.VirtualFree((nint)state, 0, 0x8000);
        NativeMem.VirtualFree(m, 0, 0x8000);
    }
}
