using System.Diagnostics;

internal static unsafe partial class Program
{
    private static void Test258(delegate* unmanaged<nint,int*,int,nint,nint> gather,
        nint ctx, nint src, nint dst, byte* cfg)
    {
        var rng = new Random(258);
        var bins = new Span<byte>(cfg + 0x1000, 8192);
        var fence = new Span<byte>(cfg + 0x3000, 64);
        fence.Fill(0xA5);
        bool AllEqual(ReadOnlySpan<byte> s,byte value) => s.IndexOfAnyExcept(value)<0;
        void Prepare(int n, string pattern, uint mask=0xffffffff)
        {
            int pages=(n+1022)/1023;
            *(nint*)(ctx+24)=src; *(int*)(ctx+40)=pages*1024-n; *(int*)(ctx+44)=pages;
            rng.NextBytes(new Span<byte>((void*)src,pages*16384));
            for(int page=0;page<pages;page++) *(nint*)(src+page*16384+16368)=src+(page+1)*16384;
            for(int i=0;i<n;i++){
                if(i%1024==1023) continue;
                uint* item=(uint*)(src+16*i);
                uint ordered=unchecked((uint)(src+16*(i+1)));
                *item=pattern switch {
                    "ordered"=>ordered,
                    "last"=>i==n-1-(n%1024==0?1:0)?0:ordered,
                    "uniform"=>7u,
                    "single"=>0xf0000000u|(*item&0x7ff),
                    "two"=>0x50101010u^(*item&0x802003ffu),
                    "three"=>*item,
                    "edges"=>new uint[]{0xffffffff,0x80000000,0x7fffffff,0,1}[i%5],
                    "mask"=>0xaaaaccccu^(*item&mask),
                    _=>throw new ArgumentException(pattern)
                };
                item[1]=(uint)i; // duplicate keys carry distinct original positions
            }
        }
        bool Verify(int n, int expected=-1)
        {
            int count=-1, cap=((n+1022)/1023)*16384;
            var data=new Span<byte>((void*)dst,n*16);
            var tail=new Span<byte>((void*)(dst+cap*2),64);
            tail.Fill(0x5A);
            cfg[4]=0;
            if(gather(ctx,&count,0,dst)!=dst||count!=n)return false;
            var reference=data.ToArray();
            for(int busy=1;busy>=0;busy--){
                cfg[4]=2;cfg[8]=(byte)busy;
                data.Fill(0xCE);count=-1;
                new Span<byte>(cfg+64,32).Clear();
                new Span<byte>(cfg+0x1000,8192).Fill(0xBC);
                if(gather(ctx,&count,0,dst)!=dst||count!=n||!data.SequenceEqual(reference)||cfg[8]!=busy)return false;
                if(!AllEqual(tail,0x5A)||!AllEqual(new Span<byte>(cfg+0x3000,64),0xA5))return false;
                if(busy!=0&&!AllEqual(new Span<byte>(cfg+0x1000,8192),0xBC))return false;
                if(busy==0&&expected>=0){
                    if(*(long*)(cfg+64)!=(expected==0?1:0)||*(long*)(cfg+72)!=(expected>0?1:0)
                        ||*(long*)(cfg+80)!=expected||*(long*)(cfg+88)!=(expected==2?1:0))return false;
                }
            }
            return true;
        }
        foreach(var (pattern,passes) in new[]{("ordered",0),("uniform",0),("single",1),("two",2),("three",3),("last",-1),("edges",3)}){
            Prepare(997,pattern);
            Check($"258 {pattern} stable, contention, bounds and pass count",Verify(997,passes));
        }
        foreach(int n in new[]{768,769,1023,1024,1025,1599,1600,2046,2047,2050,4095,8192,32768}){
            Prepare(n,"ordered");
            bool ok=Verify(n,0);
            Prepare(n,"last");ok &= Verify(n);
            Prepare(n,"three");ok &= Verify(n,3);
            Check($"258 page links, late inversion and random n={n}",ok);
        }
        bool varied=true;
        for(int i=0;i<256;i++){
            uint mask=i<32?1u<<i:i<64?uint.MaxValue>>(i-32):(uint)rng.NextInt64(1L<<32);
            int n=rng.Next(768,1024);
            Prepare(n,"mask",mask);
            varied &= Verify(n);
        }
        Check("258 differential masks including bit 31, bins 1 through 2047",varied);
        Check("258 crowd fence preserved",AllEqual(fence,0xA5));
        foreach(var (n,pattern,mode,busy,timed) in new[]{
            (767,"ordered",2,0,false),(1000,"single",0,0,false),(1600,"three",2,1,false),
            (1000,"two",1,0,true),(1000,"two",2,0,true),(2048,"ordered",2,0,true)}){
            Prepare(n,pattern);
            cfg[4]=(byte)mode;cfg[8]=(byte)busy;
            new Span<byte>(cfg+96,24).Clear();
            int count=0;
            cfg[60]=0;
            gather(ctx,&count,0,dst);
            bool ok=AllEqual(new Span<byte>(cfg+96,24),0);
            cfg[60]=1;
            gather(ctx,&count,0,dst);
            ok &= count==n && (*(long*)(cfg+96)>0)==timed && *(long*)(cfg+104)==(timed?1:0)
                && *(long*)(cfg+112)==(timed?n:0);
            Check($"258 timer n={n} mode={mode} busy={busy}",ok);
            cfg[8]=cfg[60]=0;
        }
        fence.Clear();bins.Clear();
        if(Environment.GetEnvironmentVariable("FOPT_GATHER_BENCH")!="1")return;
        double Time(byte mode, int iterations){
            cfg[4]=mode;
            int count=0;
            long start=Stopwatch.GetTimestamp();
            for(int i=0;i<iterations;i++)gather(ctx,&count,0,dst);
            return Stopwatch.GetElapsedTime(start).TotalMicroseconds/iterations;
        }
        foreach(int n in new[]{128,767,768,1000,1600,2048,4096,8190}){
            foreach(string pattern in new[]{"ordered","last","single","two","three"}){
                Prepare(n,pattern);
                for(byte mode=0;mode<3;mode++)Time(mode,12);
                int iterations=Math.Clamp(120000/n,12,500);
                for(int j=0;j<9;j++){
                    for(int k=0;k<3;k++){
                        byte mode=(byte)((j+k)%3);
                        double us=Time(mode,iterations);
                        Console.WriteLine(FormattableString.Invariant($"SORT258,{n},{pattern},{j},{mode},{us:F5}"));
                    }
                }
            }
        }
    }
}
