using Microsoft.Win32;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Buffers.Binary;
internal static partial class Program {
    const string Pipe="AIObservatory.Evidence.25";
    // Freeze bit positions across process restarts. A new vocabulary needs a new pipe version.
    static readonly Lazy<Signal[]> Vocabulary=new(()=>Apps.Values.Distinct().Order(StringComparer.Ordinal)
        .SelectMany(id=>new[]{Installed(id),new Signal("running",id,"cim","inferred")})
        .Concat(Plugins.Values.Distinct().Order(StringComparer.Ordinal).Select(id=>new Signal("extension",id,"managed_extension","observed")))
        .Concat(Cli.Values.Order(StringComparer.Ordinal).Select(id=>new Signal("cli",id,"npm","observed"))).ToArray());
    static readonly object SnapshotLock=new();
    static ulong bits;
    static long expires;
    static bool received;
    static volatile bool enrolled;
    static ulong Encode(IEnumerable<Signal> values){
        ulong mask=0;
        foreach(var value in values){
            int n=Array.IndexOf(Vocabulary.Value,value);
            if(n<0||n>=63)throw new InvalidDataException();
            mask|=1UL<<n;
        }
        return mask;
    }
    static bool Merge(ulong mask,HashSet<Signal> output){
        if((mask>>Vocabulary.Value.Length)!=0)return false;
        for(int i=0;i<Vocabulary.Value.Length;i++)if((mask&(1UL<<i))!=0)output.Add(Vocabulary.Value[i]);
        return true;
    }
    static bool SessionTest(){
        var values=new HashSet<Signal>();
        var mask=Encode(new[]{Installed("cursor"),Installed("ollama")});
        return Merge(mask,values)&&Merge(mask,values)&&values.Count==2&&!Merge(ulong.MaxValue,values);
    }
    [SupportedOSPlatform("windows")]
    static bool UserEnabled(){
        using var machine=Registry.LocalMachine.OpenSubKey(Root);
        return machine?.GetValue("Enabled") is 1 && machine.GetValue("UserEvidence") is 1;
    }
    static void ClearSession(){lock(SnapshotLock){bits=0;received=false;expires=0;}}
    [SupportedOSPlatform("windows")]
    static Health MergeSessions(HashSet<Signal> output){
        lock(SnapshotLock){
            if(!UserEnabled()){ClearSession();return Health.Unsupported;}
            if(!received||Environment.TickCount64>=expires){ClearSession();return Health.Partial;}
            bool limited=(bits>>63)!=0;
            Merge(bits&long.MaxValue,output);ClearSession();
            return limited?Health.Partial:Health.Available;
        }
    }
    [SupportedOSPlatform("windows")]
    static async Task Receive(){
        var acl=new PipeSecurity();
        void Rule(WellKnownSidType sid,PipeAccessRights rights,AccessControlType access)=>acl.AddAccessRule(
            new PipeAccessRule(new SecurityIdentifier(sid,null),rights,access));
        acl.SetAccessRuleProtection(true,false);
        Rule(WellKnownSidType.NetworkSid,PipeAccessRights.FullControl,AccessControlType.Deny);
        Rule(WellKnownSidType.LocalServiceSid,PipeAccessRights.FullControl,AccessControlType.Allow);
        Rule(WellKnownSidType.InteractiveSid,PipeAccessRights.WriteData|PipeAccessRights.Synchronize,AccessControlType.Allow);
        while(!Stop.IsCancellationRequested){
            try{
                if(!enrolled||!UserEnabled()){ClearSession();await Task.Delay(1000,Stop.Token);continue;}
                using var server=NamedPipeServerStreamAcl.Create(Pipe,PipeDirection.In,1,PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous|PipeOptions.FirstPipeInstance,128,0,acl);
                using var deadline=CancellationTokenSource.CreateLinkedTokenSource(Stop.Token);
                deadline.CancelAfter(2000);
                await server.WaitForConnectionAsync(deadline.Token);
                byte[] data=new byte[9];
                await server.ReadExactlyAsync(data.AsMemory(0,8),deadline.Token);
                if(await server.ReadAsync(data.AsMemory(8),deadline.Token)!=0||!UserEnabled()||!enrolled)continue;
                ulong mask=BinaryPrimitives.ReadUInt64LittleEndian(data);
                if(((mask&long.MaxValue)>>Vocabulary.Value.Length)!=0)continue;
                lock(SnapshotLock){
                    if(Environment.TickCount64>=expires)ClearSession();
                    using var machine=Registry.LocalMachine.OpenSubKey(Root);
                    var interval=Math.Clamp(machine?.GetValue("IntervalSeconds") as int? ??1800,10,86400);
                    bits|=mask;received=true;expires=Environment.TickCount64+(interval+30)*1000L;
                }
            }catch(OperationCanceledException){}
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException){
                if(Environment.TickCount64>=nextPipeLog){Log(104,"sessions=unavailable");nextPipeLog=Environment.TickCount64+300000;}
                await Task.Delay(1000,Stop.Token);
            }
            await Task.Delay(100,Stop.Token);
        }
    }
    static long nextPipeLog;
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafePipeHandle CreateFile(string path,uint access,uint share,IntPtr security,uint mode,uint flags,IntPtr template);
    [DllImport("kernel32.dll")]static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe,out uint id);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern IntPtr OpenSCManager(string? host,string? db,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern IntPtr OpenService(IntPtr scm,string name,uint access);
    [DllImport("advapi32.dll")]static extern bool QueryServiceStatusEx(IntPtr service,int level,[Out] uint[] data,uint bytes,out uint needed);
    [DllImport("advapi32.dll")]static extern bool CloseServiceHandle(IntPtr h);
    [SupportedOSPlatform("windows")]
    static bool Verified(NamedPipeClientStream client){
        var scm=OpenSCManager(null,null,1);
        if(scm==IntPtr.Zero)return false;
        var svc=OpenService(scm,ServiceName,4);
        try{
            var fields=new uint[9];
            return svc!=IntPtr.Zero&&QueryServiceStatusEx(svc,0,fields,36,out _)&&fields[1]==4&&
                GetNamedPipeServerProcessId(client.SafePipeHandle,out var id)&&fields[7]==id;
        }finally{if(svc!=IntPtr.Zero)CloseServiceHandle(svc);CloseServiceHandle(scm);}
    }
    [SupportedOSPlatform("windows")]
    static async Task<int> Session(){
        using var current=WindowsIdentity.GetCurrent();
        if(!Environment.UserInteractive||current.IsSystem||new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator))return 2;
        long next=0;
        while(UserEnabled()&&ReadPolicy()!=null){
            if(Environment.TickCount64>=next){
                using var machine=Registry.LocalMachine.OpenSubKey(Root);
                int interval=Math.Clamp(machine?.GetValue("IntervalSeconds") as int? ??1800,10,86400);
                var watch=System.Diagnostics.Stopwatch.StartNew();
                using var process=System.Diagnostics.Process.GetCurrentProcess();
                var cpu=process.TotalProcessorTime;
                var sample=Encode(Observe(true));
                if(sessionPartial)sample|=1UL<<63;
                process.Refresh();
                Console.WriteLine($"{diagnostics} ms={watch.ElapsedMilliseconds} CPUms={(process.TotalProcessorTime-cpu).TotalMilliseconds} RSS={process.WorkingSet64}");
                var data=new byte[8];BinaryPrimitives.WriteUInt64LittleEndian(data,sample);
                for(int attempt=0;attempt<5&&UserEnabled();attempt++){
                    try{
                        // Request FILE_WRITE_DATA only. GENERIC_WRITE includes pipe instance creation.
                        using var handle=CreateFile(@"\\.\pipe\"+Pipe,0x100002,0,IntPtr.Zero,3,0x40100000,IntPtr.Zero);
                        if(handle.IsInvalid)throw new IOException();
                        using var client=new NamedPipeClientStream(PipeDirection.Out,true,true,handle);
                        if(!Verified(client)||!UserEnabled())return 2;
                        using var limit=new CancellationTokenSource(1000);
                        await client.WriteAsync(data,limit.Token);
                        break;
                    }catch(Exception e) when(e is IOException or TimeoutException or OperationCanceledException){
                        Console.Error.WriteLine("Local service unavailable");
                        await Task.Delay(1000);
                    }
                }
                next=Environment.TickCount64+interval*1000L;
            }
            await Task.Delay(2000);
        }
        return 0;
    }
    static bool sessionPartial;
}
