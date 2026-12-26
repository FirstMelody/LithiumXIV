// Minimal Dalamud service doubles. No client process or plugin host is involved.
namespace Dalamud.Plugin { public interface IDalamudPlugin : IDisposable { } }
namespace Dalamud.Game.Command { public class CommandInfo { public CommandInfo(Action<string, string> run) { } public string HelpMessage = ""; } }
namespace Dalamud.Game.ClientState.Conditions { public enum ConditionFlag { BoundByDuty, BoundByDuty56, BetweenAreas, OccupiedInCutSceneEvent, InCombat } }
namespace Dalamud.Plugin.Services
{
    public class ICommandManager { public bool AddHandler(string command, Dalamud.Game.Command.CommandInfo info) => true; public void RemoveHandler(string cmd) { } }
    public class IFramework
    {
        public event Action<IFramework>? Update;
        public int Listeners => Update?.GetInvocationList().Length ?? 0;
        public void Tick() => Update?.Invoke(this);
        public TimeSpan UpdateDelta => default;
    }
    public class IChatGui { public string last = ""; public void Print(string s) => last = s; public void PrintError(string s) => last = s; }
    public class IClientState { public bool IsLoggedIn => true; public bool IsPvP => false; public bool IsGPosing => false; public bool IsClientIdle() => false; public uint TerritoryType { get; set; } = 1; }
    public class IPluginLog { public string last = ""; public void Information(string s) => last = s; public void Warning(string s) => last = s; public void Error(string s) => last = s; public void Warning(Exception e, string s) => last = s; public void Error(Exception e, string s) => last = s; }
    public class ICondition { public bool this[Dalamud.Game.ClientState.Conditions.ConditionFlag flag] => false; }
    public class FakeObject { public uint EntityId => 0; public nint Address => 0; public System.Numerics.Vector3 Position => default; }
    public class IObjectTable { public FakeObject? LocalPlayer => null; }
    public class IPartyList { public int Length => 0; public FakeObject? this[int i] => null; }
    public class ITargetManager { public FakeObject? Target => null; public FakeObject? SoftTarget => null; public FakeObject? FocusTarget => null; }
}
