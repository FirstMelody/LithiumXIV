using System.Diagnostics;
using System.Runtime.InteropServices;
using LithiumXIV;
internal static unsafe partial class Program
{
    private static void Test254(ClientGroup group)
    {
        nint m=NativeMem.VirtualAlloc(0,0x2000000,0x3000,0x40);
        byte* cfg=(byte*)Alloc(0x23000);
        if(m==0||cfg==null)throw new OutOfMemoryException();
        void Put(int offset,byte[] code)=>NativeMem.CopyToExec(m+offset,code);
        void Install(int site,int target){
            byte[] branch=NativeMem.MakeJmpRel32(m+site,m+target,out bool ok);
            if(!ok||!NativeMem.TryAtomicPatch(m+site,branch,null,out _))throw new Exception("install");
        }
        // Rebase the two verified bodies into isolated test slots. Redirect only their
        // external calls to the local merge copy and the OS memcpy recording target.
        const int sort = 0x10000, merge = 0x11000, copy = 0x12000;
        void Place(Pattern pattern, int start)
        {
            byte[] bytes = group[pattern].Bytes.ToArray();
            foreach (var op in pattern.Operands)
            {
                int destination = op.Name switch { "Merge" => merge, "Memcpy" => copy, _ => throw new InvalidDataException() };
                BitConverter.GetBytes(destination - start - op.Offset - 4).CopyTo(bytes, op.Offset);
            }
            Put(start, bytes);
        }
        Place(ClientPatterns.Gather, sort);
        Place(ClientPatterns.Merge, merge);
        Put(copy,Hex("48 B8").Concat(BitConverter.GetBytes((long)GetProcAddress(GetModuleHandleW("ntdll.dll"),"memcpy"))).Concat(Hex("FF E0")).ToArray());
        if(*(long*)(m+copy+2)==0)throw new Exception("memcpy");
        Put(0x1000,StubBuilders.Gather((ulong)cfg,(ulong)(m+sort)));
        Install(sort+Compatibility.GatherOffset,0x1000);
        var gather=(delegate* unmanaged<nint,int*,int,nint,nint>)(m+sort);
        var rng=new Random(254);
        nint ctx=m+0x5000,src=m+0x1000000,dst=m+0x1200000;
        foreach(int n in new[]{1,17,511,512,513,767,768,769,1023,1024,1600,2047,2048,2049,4031,8190,16376}){
            int pages=(n+1022)/1023;
            *(nint*)(ctx+24)=src;*(int*)(ctx+40)=pages*1024-n;*(int*)(ctx+44)=pages;
            bool ok=true;
            for(int kind=0;kind<5;kind++){
                rng.NextBytes(new Span<byte>((void*)src,pages*16384));
                for(int i=0;i<pages;i++)*(nint*)(src+i*16384+16368)=src+(i+1)*16384;
                for(int i=0;i<n;i++){
                    if(i%1024==1023)continue;
                    uint* item=(uint*)(src+16*i);
                    *item=kind switch{0=>*item,1=>7,2=>(uint)(i%9),3=>(uint)(n-i),_=>(uint)i};
                    item[1]=(uint)i;
                }
                int count=0;
                cfg[4]=0;
                ok &= gather(ctx,&count,0,dst)==dst && count==n;
                var span=new Span<byte>((void*)dst,n*16);
                byte[] reference=span.ToArray();
                foreach(byte mode in new byte[]{1,2})
                foreach(int busy in new[]{0,1}){
                    cfg[4]=mode;cfg[8]=(byte)busy;
                    span.Clear();count=0;
                    ok &= gather(ctx,&count,0,dst)==dst && count==n && span.SequenceEqual(reference) && cfg[8]==busy;
                }
                cfg[8]=0;
                if(kind==0&&n>=512){
                    double Time(byte mode){
                        cfg[4]=mode;
                        long ts=Stopwatch.GetTimestamp();
                        int received=0;
                        for(int j=0;j<60;j++)gather(ctx,&received,0,dst);
                        return Stopwatch.GetElapsedTime(ts).TotalMicroseconds/60;
                    }
                    double before=Time(0),after=Time(1);
                    Console.WriteLine($"BENCH gather n={n} {before:F2} -> {after:F2} us");
                }
            }
            Check($"254 gather n={n} stable bytes, keys, tail, contention",ok);
        }
        Check("254 nonempty accelerated batches",*(long*)(cfg+24)>0 && *(long*)(cfg+32)>0);
        Test258(gather,ctx,src,dst,cfg);
        TestSmallGather(gather,ctx,src,dst,cfg);
        // Simulate the two original call sites. The animation clock increments an independent counter.
        Put(0x2078e0,Hex("FF 01 C3"));
        Put(0x25d5d6,Hex("B8 01 00 00 00 EB 00 48 81 C4 B0 00 00 00 41 5C C3"));
        Put(0x25d7b1,Hex("31 C0 48 81 C4 B0 00 00 00 41 5C C3"));
        Put(0x258e45,Hex("FF 41 48 C3"));
        Put(0x2000,StubBuilders.Sample((ulong)cfg,(ulong)(m+0x25d520),(ulong)(m+0x2078e0)));
        Put(0x3000,StubBuilders.Finish((ulong)cfg,(ulong)(m+0x258e40)));
        // push r12; allocate shadow and locals; set partial offset, mode, skeleton.
        var head=Hex("41 54 48 81 EC B0 00 00 00 4D 89 CC 44 88 84 24 98 00 00 00 48 89 94 24 A0 00 00 00 90 90 90 90");
        Put(0x4000,head);Install(0x4000+head.Length,0x2000);
        var sample=(delegate* unmanaged<int*,nint,int,int,int>)(m+0x4000);
        var finish=(delegate* unmanaged<nint,void>)(m+0x3000);
        nint sk=m+0xa000;
        *(nint*)(sk+0xb8)=sk+1280;*(nint*)(sk+104)=sk+4096;
        byte* slot=cfg+0x3000+(unchecked((uint)((nuint)sk>>4)*0x61c88647u)>>20)*32;
        *(nint*)slot=sk;*(nint*)(slot+8)=sk+1280;*(nint*)(slot+16)=sk+4096;
        *(int*)(slot+24)=7;
        int clocks=0;
        Check("254 disabled sampling",sample(&clocks,sk,1,0)==1);
        *(int*)cfg=7;
        Check("254 special animation unaffected",sample(&clocks,sk,0,0)==1);
        Check("254 non-first cannot start skip",sample(&clocks,sk,1,560)==1);
        *(nint*)(sk+104)+=16;
        Check("254 replaced partial fails open",sample(&clocks,sk,1,0)==1);
        *(nint*)(sk+104)-=16;
        Check("254 both partials deferred",sample(&clocks,sk,1,0)==0 && sample(&clocks,sk,1,560)==0);
        finish(sk);finish(sk);
        Check("254 matched finish consumed once",*(int*)(sk+72)==1 && *(long*)(cfg+16)==1);
        *(int*)cfg=8;
        Check("254 stale entry ignored and clocks preserved",sample(&clocks,sk,1,0)==1 && clocks==7);
        NativeMem.VirtualFree((nint)cfg,0,0x8000); NativeMem.VirtualFree(m,0,0x8000);
    }
}
