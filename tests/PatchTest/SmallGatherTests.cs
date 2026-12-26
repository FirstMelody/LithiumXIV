using LithiumXIV;

internal static unsafe partial class Program
{
    private static void TestSmallGather(delegate* unmanaged<nint, int*, int, nint, nint> gather,
        nint ctx, nint src, nint dst, byte* cfg)
    {
        const int Page = 0x4000;
        var random = new Random(264);
        var pageBytes = new Span<byte>((void*)src, Page);
        var output = new Span<byte>((void*)dst, 2 * Page + 64);
        var bins = new Span<byte>(cfg + 0x1000, 8192);
        var guard = new Span<byte>(cfg + 0x3000, 64);
        var countersGuard = new Span<byte>(cfg + 200, 56);
        guard.Fill(0x6B);
        countersGuard.Fill(0xCB);
        void ResetGather()
        {
            new Span<byte>(cfg + 24, 36).Clear();
            new Span<byte>(cfg + 64, 136).Clear();
        }
        long Counter(int offset) => *(long*)(cfg + offset);
        *(nint*)(ctx + 24) = src;
        *(int*)(ctx + 44) = 1;
        *(int*)(cfg + 60) = 1;
        bool exact = true, bounds = true, paths = true, timing = true;
        for (int n = 1; n < 768; n++)
        {
            *(int*)(ctx + 40) = 1024 - n;
            random.NextBytes(pageBytes);
            for (int i = 0; i < n; i++)
            {
                var item = (uint*)(src + 16 * i);
                item[0] = (n % 5) switch
                {
                    0 => (uint)(n - i),
                    1 => i == n - 1 ? 0 : (uint)(i + 1),
                    2 => (uint)(i % 3) * 0x7FFFFFFFu,
                    3 => item[0],
                    _ => (uint)i / 3
                };
                item[1] = (uint)i; // A permutation of equal keys must fail the byte comparison.
            }

            var original = pageBytes.ToArray();
            int count = -1;
            cfg[4] = 0;
            gather(ctx, &count, 0, dst);
            var expected = output[..(n * 16)].ToArray();
            bool inverted = !expected.AsSpan().SequenceEqual(original.AsSpan(0, n * 16));
            for (int busy = 0; busy <= 1; busy++)
            {
                cfg[4] = 2;
                cfg[8] = (byte)busy;
                output.Fill(0x5A);
                bins.Fill(0xA5);
                ResetGather();
                count = -1;
                exact &= gather(ctx, &count, 0, dst) == dst && count == n &&
                    expected.AsSpan().SequenceEqual(output[..(n * 16)]);
                bool tiny = inverted && n <= 16;
                bool compact = inverted && n is >= 17 and <= 255 && busy == 0;
                bool medium = inverted && n >= 256 && busy == 0;
                bool handled = tiny || compact || medium || !inverted;
                paths &= Counter(24) == (handled ? 1 : 0) && Counter(32) == (handled ? n : 0) &&
                    Counter(40) == (inverted ? 0 : 1) && Counter(48) == 1 &&
                    Counter(120) == (tiny ? 1 : 0) && Counter(128) == (medium ? 1 : 0) &&
                    Counter(136) == (compact ? 1 : 0) && cfg[8] == busy &&
                    Counter(168) == (handled ? 0 : 1) &&
                    Counter(176) == 0 && Counter(184) == 0 && Counter(192) == 0 &&
                    new ReadOnlySpan<byte>(cfg + 64, 56).IndexOfAnyExcept((byte)0) < 0;
                timing &= (Counter(144) > 0) == handled &&
                    Counter(152) == (handled ? 1 : 0) && Counter(160) == (handled ? n : 0);
                bounds &= pageBytes.SequenceEqual(original) && guard.IndexOfAnyExcept((byte)0x6B) < 0 &&
                    output[(2 * Page)..].IndexOfAnyExcept((byte)0x5A) < 0 &&
                    bins[(medium ? 4096 : compact ? 1024 : 0)..].IndexOfAnyExcept((byte)0xA5) < 0;
                if (handled)
                    bounds &= output[(n * 16)..Page].IndexOfAnyExcept((byte)0x5A) < 0 &&
                        output[(Page + (medium || compact ? n * 16 : 0))..].IndexOfAnyExcept((byte)0x5A) < 0;
            }
        }
        Check("264 single-page lengths 1..767 preserve count, pointer, stable payload and unsigned keys", exact);
        Check("264 single-page input, output and scratch fences", bounds);
        Check("264 busy workspace falls back, no large-batch timing contamination", paths);
        Check("small scan and sort timers cover only completed plugin paths", timing);

        // Exercise odd and even numbers of non-adjacent varying bytes.
        // The output must land in the same buffer for every pass count.
        bool digitMasks = true;
        *(int*)(ctx + 40) = 1024 - 255;
        *(int*)(cfg + 8) = 0;
        for (int mask = 1; mask < 16; mask++)
        {
            uint varying = 0;
            for (int b = 0; b < 4; b++)
                if ((mask & (1 << b)) != 0) varying |= 0xFFu << (8 * b);
            for (int i = 0; i < 255; i++)
            {
                uint* item = (uint*)(src + 16 * i);
                uint key = i switch { 0 => uint.MaxValue, 1 => 0, _ => (uint)random.NextInt64(1L << 32) };
                item[0] = (key & varying) | (0xA5A5A5A5u & ~varying);
                item[1] = (uint)i;
            }
            int count = -1;
            cfg[4] = 0;
            gather(ctx, &count, 0, dst);
            var expected = output[..(255 * 16)].ToArray();
            ResetGather();
            cfg[4] = 2;
            output.Fill(0x5A);
            digitMasks &= gather(ctx, &count, 0, dst) == dst && count == 255 && Counter(136) == 1 &&
                expected.AsSpan().SequenceEqual(output[..(255 * 16)]) &&
                output[(255 * 16)..Page].IndexOfAnyExcept((byte)0x5A) < 0 &&
                output[(Page + 255 * 16)..].IndexOfAnyExcept((byte)0x5A) < 0;
        }
        Check("packed stable radix covers all 15 varying-byte masks without touching unused tails", digitMasks);

        // If the output aliases the input, the client must snapshot the whole
        // page before sorting. A direct ascending scan could overwrite later keys.
        *(int*)(ctx + 40) = 1024 - 512;
        *(int*)(cfg + 8) = 0;
        *(nint*)(ctx + 24) = dst;
        var input = new byte[Page];
        random.NextBytes(input);
        int size = -1;
        input.CopyTo(output);
        cfg[4] = 0;
        gather(ctx, &size, 0, dst);
        var reference = output[..8192].ToArray();
        input.CopyTo(output);
        cfg[4] = 2;
        ResetGather();
        Check("264 overlapping input uses client snapshot", gather(ctx, &size, 0, dst) == dst &&
            size == 512 && reference.AsSpan().SequenceEqual(output[..8192]) &&
            Counter(48) == 1 && Counter(24) == 0 && Counter(176) == 1 && Counter(152) == 0);
        *(nint*)(ctx + 24) = src;

        // Saturate three packed lanes in one bin. Carrying a count into its
        // neighbour or treating cursor 254 as signed corrupts the result.
        for (int i = 0; i < 255; i++)
        {
            uint* item = (uint*)(src + 16 * i);
            item[0] = 0xFFFFFF00u | (uint)((254 - i) % 5);
            item[1] = (uint)i;
        }
        *(int*)(ctx + 40) = 1024 - 255;
        cfg[4] = 0;
        gather(ctx, &size, 0, dst);
        var saturated = output[..(255 * 16)].ToArray();
        bool diagnostic = true;
        foreach (var (mode, busy, timer, reason) in new[]
                 { (1, 0, 1, 192), (2, 1, 1, 168), (2, 0, 0, 0), (2, 0, 1, 0) })
        {
            ResetGather();
            cfg[4] = (byte)mode;
            cfg[8] = (byte)busy;
            cfg[60] = (byte)timer;
            output.Fill(0xCD);
            diagnostic &= gather(ctx, &size, 0, dst) == dst && size == 255 &&
                saturated.AsSpan().SequenceEqual(output[..(255 * 16)]) && cfg[8] == busy &&
                Counter(48) == 1 && Counter(24) == (reason == 0 ? 1 : 0) &&
                Counter(136) == Counter(24) && Counter(168) == (reason == 168 ? 1 : 0) &&
                Counter(192) == (reason == 192 ? 1 : 0) &&
                Counter(152) == (reason == 0 ? timer : 0) && Counter(160) == 255 * Counter(152) &&
                (Counter(144) > 0) == (Counter(152) != 0);
        }
        Check("packed cursor saturation, legacy mode, contention and disabled timing", diagnostic);

        // Multiple pages with a short reported total must not take the
        // direct path, even if the last page is disjoint from the output.
        *(nint*)(src + Page - 16) = src + Page;
        *(nint*)(src + 2 * Page - 16) = 0;
        *(int*)(ctx + 44) = 2;
        *(int*)(ctx + 40) = 2048 - 255;
        ResetGather();
        output.Fill(0xCD);
        Check("inconsistent page count goes through original gather", gather(ctx, &size, 0, dst) == dst &&
            size == 255 && saturated.AsSpan().SequenceEqual(output[..(255 * 16)]) &&
            Counter(48) == 1 && Counter(24) == 0 && Counter(184) == 1 && Counter(152) == 0);
        *(int*)(ctx + 44) = 1;
        *(int*)(ctx + 40) = 1024 - 900;
        *(int*)(cfg + 8) = 1;
        ResetGather();
        Check("large contention counted once without timing the client", gather(ctx, &size, 0, dst) == dst &&
            size == 900 && Counter(48) == 1 && Counter(24) == 0 && Counter(168) == 1 &&
            Counter(104) == 0 && Counter(152) == 0 && cfg[8] == 1);
        Check("gather counters leave the next configuration range intact",
            countersGuard.IndexOfAnyExcept((byte)0xCB) < 0);
        *(int*)(cfg + 8) = 0;
        *(int*)(cfg + 60) = 0;
        countersGuard.Clear();
        bins.Clear();
        guard.Clear();
    }
}
