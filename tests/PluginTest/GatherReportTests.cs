using System.Diagnostics;

namespace LithiumXIV;

public sealed unsafe partial class Plugin
{
    private static void TestGatherReport(BenchSettings settings)
    {
        static bool Includes(string report, params string[] expected)
        {
            var fields = report.Split(' ');
            return expected.All(field => fields.Contains(field));
        }

        // Two complete frame intervals catch accidental per-batch or
        // per-timestamp divisions. Keep the running benchmark untouched.
        var w = new Window(1, settings) { N = 3, TicksPerMicro = 1000 };
        w.Ticks[1] = Stopwatch.Frequency / 60;
        w.Ticks[2] = 2 * w.Ticks[1];
        Check("gather timers distinguish no samples from zero duration", Includes(FormatReport(w),
            "timed=0", "sortUs=-1.000", "smallUs=-1.000", "fastUs=-1.000"));

        w.Batches = 30; w.Fast = 20; w.FastCommands = 6400;
        w.AllOrdered = 7; w.Ordered = 3; w.Sorted = 2;
        w.Tiny = 5; w.Compact = 4; w.Medium = 2;
        w.Busy = 1; w.Alias = 2; w.OtherPages = 3; w.OtherMode = 4;
        w.Large = 5; w.Commands = 4890; w.SortTicks = 9000;
        w.SmallTimed = 15; w.SmallCommands = 1510; w.SmallTicks = 25500;
        Check("gather report accounts for both sizes and separates client fallbacks", Includes(FormatReport(w),
            "batches=30", "fast=20", "fastCmds=6400", "fallback=10",
            "fbBusy=1", "fbAlias=2", "fbPages=3", "fbMode=4",
            "large=5", "cmds=4890", "ordered=3", "sorted=2", "sortUs=4.500",
            "smallOrdered=4", "smallInsert=5", "smallCompact=4", "smallRadix=2",
            "smallTimed=15", "smallCmds=1510", "smallUs=12.750", "timed=20", "fastUs=17.250"));

        w.Batches = 25; w.Fast = 15; w.FastCommands = w.SmallCommands;
        w.AllOrdered = 4; w.Ordered = w.Sorted = w.Large = w.Commands = w.SortTicks = 0;
        Check("small-only gather window leaves large timing unavailable", Includes(FormatReport(w),
            "large=0", "sortUs=-1.000", "timed=15", "smallUs=12.750", "fastUs=12.750"));

        w.TicksPerMicro = 0;
        Check("uncalibrated gather clock cannot report a duration", Includes(FormatReport(w),
            "sortUs=-1.000", "smallUs=-1.000", "fastUs=-1.000"));
    }
}
