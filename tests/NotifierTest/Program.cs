using System.Diagnostics;
using System.Globalization;
using LithiumXIV;

internal static unsafe class Program
{
    private const ulong Base = 0x00007F01_40000000;
    private const int Max = 65536, Limit = 200000;
    private const ulong Canary = 0x55AA11223344CCDD;
    private static readonly uint[] V1 = [0x1F1740, 0x21DF20, 0x21EDC0, 0x21E690, 0x21A4E0, 0x123456];
    private static readonly uint[] V2 = [0x1F1750, 0x21DFB0, 0x21EE50, 0x21E720, 0x21A5F0, 0x123457];
    private static readonly NotifierFilter Filter = new(
        V1[0], V2[0], V1[1], V2[1], V1[2], V2[2], V1[3], V2[3], V1[4], V2[4]);
    private static int checks;
    private static long sink;

    public static void Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        var nodes = new byte[(Limit + 1) * 64];
        var tables = new ulong[36 * 3];
        for (int a = 0; a < 6; a++)
        for (int b = 0; b < 6; b++)
        {
            tables[(6 * a + b) * 3 + 1] = Base + V1[a];
            tables[(6 * a + b) * 3 + 2] = Base + V2[b];
        }
        // Unknowns with identical low 32 bits to a known slot must stay active.
        tables[35 * 3 + 1] = Base + V1[0] + (1UL << 32);
        tables[35 * 3 + 2] = Base + V2[0] + (1UL << 32);
        fixed (byte* p = nodes)
        fixed (ulong* v = tables)
        {
            Check(null, Max, new(0, 0, 0));
            int count = 0;
            for (int pair = 0; pair < 36; pair++)
            for (int a = 0; a < 4; a++)
            for (int b = 0; b < 8; b++)
            for (int c = 0; c < 8; c++)
            {
                byte* q = p + 64 * count++;
                Set(q, v + pair * 3, q + 64,
                    (uint)((a & 1) | ((a & 2) << 3)),
                    (uint)((b & 1) | ((b & 2) << 3) | ((b & 4) << 4)),
                    (uint)(((c & 1) << 4) | ((c & 2) << 12) | ((c & 4) << 18)));
            }
            Set(p + 64 * count, null, null, 0, 0, 0);
            foreach (int cap in new[] { 0, 1, 32, count, Max }) Check(p, cap);

            Set(p, v + 28 * 3, null, 0, 0, 0x2000);
            Check(p, 1, new(1, 1, 0));
            Check(p, 0, new(1, -1, 0));
            Set(p, v + 30 * 3, null, 0, 0, 0);
            Check(p, 0, new(1, 0, -1));
            Set(p, v + 35 * 3, null, 0, 0, 0);
            Check(p, 1, new(1, 1, 1));
            Set(p, v + 14 * 3, null, 0, 0x51, 0);
            Check(p, 1, new(1, 0, 0));
            *(uint*)(p + 0x20) = 0x11;
            Check(p, 1, new(1, 1, 1));

            for (int i = 0; i <= Limit; i++)
                Set(p + 64 * i, v + 35 * 3, i < Limit ? p + 64 * (i + 1) : null, 0, 0, 0);
            Check(p + 64 * (Limit + 1 - Max), Max, new(Max, Max, Max));
            Check(p + 64 * (Limit - Max), Max, new(Max + 1, -1, -1));
            for (int i = 0; i <= Limit; i++) *(ulong**)(p + 64 * i) = v;
            Check(p + 64, Max, new(Limit, 0, 0));
            Check(p, Max, new(Limit, -1, -1));
            *(byte**)(p + 16) = p;
            Check(p, Max, new(Limit, -1, -1));

            var random = new Random(259);
            for (int i = 0; i < 96; i++)
            {
                int size = random.Next(1, 20000);
                var index = Enumerable.Range(0, size).ToArray();
                random.Shuffle(index.AsSpan());
                for (int j = 0; j < size; j++)
                    Set(p + index[j] * 64, random.Next(16) == 0 ? null : v + random.Next(36) * 3,
                        j + 1 < size ? p + index[j + 1] * 64 : null, Next(random), Next(random), Next(random));
                Check(p + index[0] * 64, i % 2 == 0 ? Max : random.Next(size));
            }
            Console.WriteLine($"PASS {checks} list comparisons, per-slot order and output guards");
            if (args.Contains("--bench")) Bench(p, v);
        }
    }

    private static uint Next(Random r) => (uint)r.NextInt64(1L << 32);

    private static void Set(byte* p, ulong* vt, byte* next, uint a, uint b, uint c)
    {
        *(ulong**)p = vt;
        *(byte**)(p + 0x10) = next;
        *(uint*)(p + 0x1C) = a;
        *(uint*)(p + 0x20) = b;
        *(uint*)(p + 0x3C) = c;
    }

    private static void Check(byte* p, int cap, NotifierFilter.Counts? expected = null)
    {
        int stride = cap + 2;
        var one = new ulong[2 * stride];
        var two = new ulong[2 * stride];
        Array.Fill(one, Canary);
        Array.Fill(two, Canary);
        fixed (ulong* a = one)
        fixed (ulong* b = two)
        {
            var x = Filter.Legacy(Base, p, a + 1, a + stride + 1, cap);
            var y = Filter.Paired(Base, p, b + 1, b + stride + 1, cap);
            if (x != y || (expected.HasValue && y != expected.Value) ||
                !one.AsSpan().SequenceEqual(two) || b[0] != Canary || b[stride - 1] != Canary ||
                b[stride] != Canary || b[2 * stride - 1] != Canary)
                throw new Exception($"case {checks} capacity {cap}: legacy={x} paired={y} expected={expected}");
            checks++;
        }
    }

    private static void Bench(byte* p, ulong* v)
    {
        const int size = 19092, repeat = 100;
        var random = new Random(258);
        var index = Enumerable.Range(0, size).ToArray();
        var output = new ulong[2 * Max];
        Console.WriteLine("layout,classes,round,mode,nsPerNode");
        fixed (ulong* first = output)
        foreach (var layout in new[] { "linear", "shuffled" })
        {
            if (layout == "shuffled") random.Shuffle(index.AsSpan());
            foreach (var pattern in new[] { "noop", "texture", "known", "mixed" })
            {
                for (int j = 0; j < size; j++)
                {
                    int pair = pattern switch { "noop" => 0, "texture" => 28, "known" => random.Next(5) * 7, _ => random.Next(36) };
                    Set(p + index[j] * 64, v + pair * 3, j + 1 == size ? null : p + index[j + 1] * 64,
                        Next(random), Next(random), Next(random));
                }
                byte* head = p + index[0] * 64;
                Check(head, Max);
                for (int round = -2; round < 10; round++)
                for (int slot = 0; slot < 2; slot++)
                {
                    bool paired = ((round + slot) & 1) != 0;
                    long sum = 0;
                    long start = Stopwatch.GetTimestamp();
                    for (int i = 0; i < repeat; i++)
                    {
                        var c = paired ? Filter.Paired(Base, head, first, first + Max, Max)
                                       : Filter.Legacy(Base, head, first, first + Max, Max);
                        sum += c.First + c.Second;
                    }
                    long elapsed = Stopwatch.GetTimestamp() - start;
                    Volatile.Write(ref sink, sum);
                    if (round >= 0) Console.WriteLine($"{layout},{pattern},{round},{(paired ? "paired" : "legacy")},{elapsed * 1e9 / Stopwatch.Frequency / repeat / size:F4}");
                }
            }
        }
    }
}
