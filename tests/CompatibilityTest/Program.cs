using LithiumXIV;
using System.Runtime.Intrinsics.X86;

if (args is ["--check", var path])
{
    try
    {
        var plan = Compatibility.Inspect(path,Avx.IsSupported);
        Console.WriteLine(plan.Report());
        return Compatibility.Modules.All(plan.Allowed) ? 0 : plan.Any ? 2 : 3;
    }
    catch (Exception e)
    {
        Console.Error.WriteLine($"SKIP {e.GetType().Name}: {e.Message}");
        return 3;
    }
}
if (args.Length != 0) { Console.Error.WriteLine("Usage: CompatibilityTest [--check <ffxiv_dx11.exe>]"); return 1; }
return Regression.Run(Environment.GetEnvironmentVariable("FOPT_GAME_EXE"));
