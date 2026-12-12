using System.Diagnostics;
using LithiumXIV;

internal static unsafe partial class Program
{
    private static void Test259(Func<int,int,string,byte[]> body)
    {
        if (!System.Runtime.Intrinsics.X86.Avx.IsSupported) return;
        var page = NativeMem.VirtualAlloc(0,0x10000,0x3000,0x40);
        var cfg = (byte*)Alloc(4096);
        const int block = 0x80000;
        var memory = Alloc(block);
        if(page==0 || cfg==null || memory==0)throw new OutOfMemoryException();
        var rand = new Random(259);
        foreach(bool bind in new[]{false,true})
        {
            string name=bind?"bind":"local";
            int mask=bind?2:1, counter=bind?128:64;
            int rva=bind?0x1EFDA60:0x1EFCB20, offset=bind?0x18:0x19;
            var exact=bind ? body(rva,0x8F,"75E20CAA3FDAAC3BBDBA84C8CF5AC278C9999EA4976D3B912F34281D2D8B7551")
                           : body(rva,0x5B,"B77CD96E0687C7F37F0A71F44E2A82520313DC98B168B998F36C7E52E9D99D8C");
            nint orig=page+0x1000, patched=page+0x2000, fast=page+0x3000;
            NativeMem.CopyToExec(orig,exact);
            NativeMem.CopyToExec(patched,exact);
            ulong image=(ulong)(patched-rva);
            var code=bind?StubBuilders.BindCopy((ulong)cfg,image):StubBuilders.LocalCopy((ulong)cfg,image);
            NativeMem.CopyToExec(fast,code);
            var jmp=NativeMem.MakeJmpRel32(patched+offset,fast,out bool inRange);
            byte[] padding=exact.AsSpan(offset,5).ToArray();
            if(!inRange || !NativeMem.TryAtomicPatch(patched+offset,jmp,padding,out _))throw new Exception("copy install");
            var reg = new UnwindRegistrar(page,0x10000,0xc000);
            Check($"259 {name} leaf unwind",reg.Add(fast,code.Length,Array.Empty<(byte,byte,byte)>(),0)==null && reg.Register()==null);
            void Init(nint p,int n,int shift,int overlap,int floats)
            {
                nint sk=p+128;
                nint src=p+0x10000+shift;
                nint dst=overlap==int.MaxValue?p+0x42000+16-shift:src+overlap;
                *(nint*)p=sk; *(nint*)(p+8)=dst; *(nint*)(p+40)=p+0x400+4;
                *(nint*)(p+64)=p+0x6000;
                *(int*)(sk+48)=n; *(nint*)(sk+56)=src; *(int*)(sk+96)=floats;
                *(nint*)(p+256)=src;
            }
            nint Call(nint fn,nint p) => ((delegate* unmanaged<nint,nint,nint>)fn)(p,p+256);
            var span=new Span<byte>((void*)memory,block);
            byte[] before=new byte[block],expected=new byte[block];
            foreach(int overlap in new[]{int.MaxValue,0,16,-16,48,-48})
            {
                bool ok=true;
                foreach(int n in new[]{0,1,2,7,8,9,10,11,14,15,16,17,31,32,33,63,95,127,160,161,255,256,257,384,511,1023,4095,4096,4097})
                {
                    rand.NextBytes(span);
                    Init(memory,n,(n%2)*16,overlap,n%37);
                    span.CopyTo(before);
                    var ret=Call(orig,memory);
                    span.CopyTo(expected);
                    foreach(int option in new[]{0,3-mask,mask,3}){
                        before.CopyTo(span);
                        *(int*)cfg=option;
                        *(int*)(cfg+4)=1;
                        *(long*)(cfg+counter)=*(long*)(cfg+counter+8)=0;
                        bool used=(option&mask)!=0 && n>=8 && n<=256 && overlap==int.MaxValue;
                        ok &= Call(patched,memory)==ret && span.SequenceEqual(expected)
                            && *(long*)(cfg+counter)==(used?1:0) && *(long*)(cfg+counter+8)==(used?n:0);
                        if(!ok)throw new Exception($"259 {name} mismatch n={n} overlap={overlap} option={option}");
                    }
                }
                Check($"259 {name} identical return, bytes, state, flags, bounds, counter overlap={overlap}",ok);
            }
            // Exercise both 16-byte alignments and every possible tail length.
            *(int*)cfg=3; *(int*)(cfg+4)=0;
            *(long*)(cfg+counter)=*(long*)(cfg+counter+8)=0;
            for(int i=0;i<256;i++){
                int n=rand.Next(8,257), shift=rand.Next(2)*16;
                rand.NextBytes(span);
                Init(memory,n,shift,int.MaxValue,rand.Next(129));
                span.CopyTo(before);
                var ret=Call(orig,memory);
                span.CopyTo(expected);before.CopyTo(span);
                if(Call(patched,memory)!=ret || !span.SequenceEqual(expected))throw new Exception($"random {name} n={n}");
            }
            Check($"259 {name} 256 randomized arrays, counters off",*(long*)(cfg+counter)==0 && *(long*)(cfg+counter+8)==0);
            // Use distinct, pre-initialized poses on each thread. Only the optional counters are shared.
            *(int*)(cfg+4)=1;
            Parallel.For(0,8,i=>{
                nint p=Alloc(block);
                try{
                    new Span<byte>((void*)p,block).Fill((byte)(i+1));
                    Init(p,159+i,16,int.MaxValue,17);
                    new Span<byte>((void*)(p+0x42000),48*(159+i)).Clear();
                    for(int j=0;j<2048;j++)Call(patched,p);
                    if(!new Span<byte>((void*)(p+0x42000),48*(159+i)).SequenceEqual(new Span<byte>((void*)(p+0x10010),48*(159+i))))
                        throw new Exception("concurrent copy");
                }finally{NativeMem.VirtualFree(p,0,0x8000);}
            });
            Check($"259 {name} parallel count and transform total",*(long*)(cfg+counter)==8*2048 && *(long*)(cfg+counter+8)==(159+166)*4*2048);
            *(int*)(cfg+4)=0;
            if(Environment.GetEnvironmentVariable("FOPT_COPY_BENCH")=="1"){
                const int spacing=0xe240, poses=512;
                nint work=Alloc(poses*spacing);
                if(work==0)throw new OutOfMemoryException();
                rand.NextBytes(new Span<byte>((void*)work,poses*spacing));
                foreach(int n in new[]{8,32,64,96,160,161,256,384}){
                    for(int i=0;i<poses;i++){
                        nint p=work+i*spacing;
                        Init(p,n,0,int.MaxValue,24);
                        *(nint*)(p+8)=p+0x9010;
                        *(nint*)(p+64)=p+0x2000;
                        *(nint*)(p+128+56)=*(nint*)(p+256)=p+0x3000;
                    }
                    foreach(int maskIndex in new[]{0,poses-1}){
                        for(int round=-1;round<9;round++){
                            for(int k=0;k<3;k++){
                                int variant=(k+round+3)%3;
                                *(int*)cfg=variant==2?3:0;
                                nint fn=variant==0?orig:patched;
                                int reps=maskIndex==0?12000:2048;
                                var start=Stopwatch.GetTimestamp();
                                for(int j=0;j<reps;j++)Call(fn,work+((j*37)&maskIndex)*spacing);
                                double ns=Stopwatch.GetElapsedTime(start).TotalNanoseconds/reps;
                                if(round>=0)Console.WriteLine(FormattableString.Invariant($"POSE259,{name},{n},{maskIndex+1},{round},{variant},{ns:F3}"));
                            }
                        }
                    }
                }
                NativeMem.VirtualFree(work,0,0x8000);
            }
            Check($"259 restore {name}",NativeMem.TryAtomicPatch(patched+offset,padding,jmp,out _) && NativeMem.VerifyBytes(patched,exact));
            reg.Unregister();
        }
        NativeMem.VirtualFree(page,0,0x8000);
        NativeMem.VirtualFree(memory,0,0x8000);
        NativeMem.VirtualFree((nint)cfg,0,0x8000);
    }
}
