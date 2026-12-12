using System;
using System.Numerics;
using System.Diagnostics;
using System.Threading;
using Dalamud.Plugin.Services;
using Dalamud.Game.ClientState.Conditions;
using FFXIVClientStructs.FFXIV.Client.Game.Object;
using FFXIVClientStructs.FFXIV.Client.Graphics.Scene;

namespace LithiumXIV;

public sealed unsafe partial class Plugin
{
    private readonly IFramework framework;
    private readonly IObjectTable objects;
    private readonly IClientState client;
    private readonly IPartyList party;
    private readonly ITargetManager targets;
    private readonly ICondition conditions;
    // Shared native data. Never publish managed pointers to worker threads.
    private byte* crowd;
    // First 120 bytes belong to LOD and gather. Bins begin at 0x1000.
    // Read-mostly settings, local counters and bind counters use separate cache lines.
    private int copyAvailable;
    private byte* CopyConfig => crowd + 0x100;
    private int CopyMode => crowd == null ? 0 : Volatile.Read(ref *(int*)CopyConfig);
    private int CopyStats => crowd == null ? 0 : Volatile.Read(ref *(int*)(CopyConfig+4));
    private long CopyCount(int offset) => Volatile.Read(ref *(long*)(CopyConfig+offset));
    private bool sampleActive, finishActive, gatherActive, far, behind;
    private int epoch, candidates, deferred, rear;
    private long frames, elapsed;
    private readonly uint[] partyIds = new uint[24];
    private const int ArenaBytes = 0x23000;
    private bool LodActive => sampleActive && finishActive;
    private void ResetLod()
    {
        if(crowd!=null) Volatile.Write(ref *(int*)crowd,0);
        candidates=deferred=rear=0;
    }

    private void UpdateLod(IFramework _)
    {
        lock(gate)
        {
            if(disposed || !LodActive || crowd==null)return;
            ResetLod();
            if(!far && !behind)return;
            long start=Stopwatch.GetTimestamp();
            try
            {
                if(!client.IsLoggedIn || client.IsPvP || client.IsGPosing || !client.IsClientIdle()
                    || conditions[ConditionFlag.BoundByDuty] || conditions[ConditionFlag.BoundByDuty56]
                    || conditions[ConditionFlag.BetweenAreas] || conditions[ConditionFlag.OccupiedInCutSceneEvent]
                    || conditions[ConditionFlag.InCombat] || framework.UpdateDelta.TotalSeconds>0.05)return;
                var me=objects.LocalPlayer;
                var mgr=GameObjectManager.Instance();
                var cm=CameraManager.Instance();
                if(me==null || mgr==null || cm==null || cm->CameraIndex<0 || cm->CameraIndex>=14)return;
                var camera=cm->CurrentCamera;
                if(camera==null || camera->RenderCamera==null || camera->RenderCamera->IsOrtho)return;
                var eye=*(Vector3*)&camera->Position;
                var view=*(Matrix4x4*)&camera->ViewMatrix;
                // Require a sane view transform before treating negative depth as behind the camera.
                var normal=new Vector3(view.M13,view.M23,view.M33);
                bool cameraValid=MathF.Abs(normal.LengthSquared()-1)<0.02f &&
                    MathF.Abs(Vector3.Dot(eye,normal)+view.M43)<0.5f;
                var projection=*(Matrix4x4*)&camera->RenderCamera->ProjectionMatrix;
                var own=((GameObject*)me.Address)->DrawObject;
                if(own==null || ((FFXIVClientStructs.FFXIV.Client.Game.Character.Character*)me.Address)->Mount.MountId!=0)return;
                var root=own->ParentObject;
                Vector3 self=me.Position;
                cameraValid &= Vector3.Dot(self-eye,normal)<-1 && projection.M11 is >0.1f and <10f && projection.M22 is >0.1f and <10f && MathF.Abs(projection.M34+1)<0.01f;
                uint target=targets.Target?.EntityId??0, focus=targets.FocusTarget?.EntityId??0, soft=targets.SoftTarget?.EntityId??0;
                int n=Math.Min((int)party.Length,partyIds.Length);
                for(int j=0;j<n;j++)partyIds[j]=party[j]?.EntityId??0;
                int tag=unchecked(++epoch);
                if(tag==0)tag=++epoch;
                var slots=mgr->Objects.IndexSorted;
                for(int i=0;i<slots.Length;i++){
                    var o=slots[i].Value;
                    if(o==null || (byte)o->ObjectKind!=1 || (nint)o==me.Address)continue;
                    var id=o->EntityId;
                    if(id==0 || id==0xe0000000 || id==target || id==focus || id==soft || partyIds.AsSpan(0,n).Contains(id))continue;
                    var pos=*(Vector3*)&o->Position;
                    float d=MathF.Min(Vector3.DistanceSquared(eye,pos),Vector3.DistanceSquared(self,pos));
                    if(!float.IsFinite(d) || d<144)continue;
                    Vector3 v=Vector3.Transform(pos+Vector3.UnitY,view);
                    float depth=-v.Z;
                    // Treat only a sphere wholly beyond a frustum plane as out of view.
                    bool back=behind && cameraValid && (depth < -4 ||
                        MathF.Abs(v.X)*projection.M11-depth>4*MathF.Sqrt(1+projection.M11*projection.M11) ||
                        MathF.Abs(v.Y)*projection.M22-depth>4*MathF.Sqrt(1+projection.M22*projection.M22));
                    if(!back && (!far || d<400))continue;
                    var draw=(CharacterBase*)o->DrawObject;
                    if(draw==null || o->DrawObject->GetObjectType()!=FFXIVClientStructs.FFXIV.Client.Graphics.Scene.ObjectType.CharacterBase || draw->ParentObject!=root || ((FFXIVClientStructs.FFXIV.Client.Game.Character.Character*)o)->Mount.MountId!=0 || draw->AnimationLoadInProgressBits!=0)continue;
                    var sk=draw->Skeleton;
                    if(sk==null || sk->Owner!=draw || sk->PartialSkeletons==null || sk->PartialSkeletonCount==0)continue;
                    candidates++;
                    if(back)rear++;
                    if(((tag+(int)id)&(back?3:1))==0)continue;
                    uint idx=unchecked((uint)((nuint)sk>>4)*0x61c88647u)>>20;
                    byte* slot=crowd+0x3000+idx*32;
                    if(*(int*)(slot+24)==tag)continue;
                    *(nint*)slot=(nint)sk;
                    *(nint*)(slot+8)=(nint)draw;
                    *(nint*)(slot+16)=(nint)sk->PartialSkeletons;
                    *(int*)(slot+28)=0;
                    *(int*)(slot+24)=tag;
                    deferred++;
                }
                if(deferred!=0)Volatile.Write(ref *(int*)crowd,tag);
            }
            catch(Exception ex){far=behind=false;ResetLod();log.Warning($"Crowd disabled: {ex.Message}");}
            finally{frames++;elapsed+=Stopwatch.GetTimestamp()-start;}
        }
    }
    private string CrowdStatus() => crowd==null ? "未分配" :
        $"lod={(LodActive?(far?"开":"关"):"未激活")} cull={(LodActive?(behind?"开":"关"):"未激活")} 候选={candidates} 视野外={rear} 本帧计划={deferred} 累计跳过={*(long*)(crowd+16)} 筛选={elapsed*1e6/Stopwatch.Frequency/Math.Max(1,frames):F1}us\n"+
        $"gather={(gatherActive?(*(int*)(crowd+4)!=0?"开":"关"):"未激活")} 批次={*(long*)(crowd+24)} 命令={*(long*)(crowd+32)} 有序={*(long*)(crowd+40)} 总批={*(long*)(crowd+48)} 最大={*(uint*)(crowd+56)} 模式={*(int*)(crowd+4)} 大批有序={*(long*)(crowd+64)} 自适应={*(long*)(crowd+72)} 轮数={*(long*)(crowd+80)} 回写={*(long*)(crowd+88)} copy={CopyMode} copyStats={CopyStats} copyReady={copyAvailable}";
}
