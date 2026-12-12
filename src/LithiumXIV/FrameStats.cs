namespace LithiumXIV;

internal static class FrameStats
{
    // Only the completed part of the buffer belongs to this measurement.
    internal static (double Fps, double P95, double P99, double Max, int Over60, int Over50) Compute(long[] ticks, int used, long frequency)
    {
        if (used < 2 || used > ticks.Length || frequency <= 0) throw new ArgumentOutOfRangeException();
        var intervals = new double[used-1];
        int over60 = 0, over50 = 0;
        for (int i=1; i<used; ++i)
        {
            if (ticks[i]<=ticks[i-1]) throw new ArgumentException("non-monotonic timestamps");
            var delta = ticks[i]-ticks[i-1];
            if (delta > frequency/60) over60++;
            if (delta > frequency/50) over50++;
            intervals[i-1] = delta*1000d/frequency;
        }
        Array.Sort(intervals);
        double P(double p) => intervals[(int)Math.Ceiling(p*intervals.Length)-1];
        return (intervals.Length*(double)frequency/(ticks[used-1]-ticks[0]),P(.95),P(.99),intervals[^1],over60,over50);
    }

    // Zero denotes disabled. Iteration mode and unavailable clocks have no time budget.
    internal static int SpinMicros(int enabled, ulong ticks, double ticksPerMicro) =>
        enabled == 0 ? 0 : ticks == 0 || !double.IsFinite(ticksPerMicro) || ticksPerMicro <= 0
            ? -1 : (int)Math.Round(ticks / ticksPerMicro);
}
