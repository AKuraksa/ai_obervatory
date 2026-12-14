using System.Runtime.InteropServices;
using System.Runtime.Versioning;
internal static partial class Program {
    const string ServiceName="AIObservatory";
    delegate void MainCallback(uint argc,IntPtr argv);
    delegate void ControlCallback(uint code);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Entry {public string Name; public MainCallback Start;}
    [StructLayout(LayoutKind.Sequential)]
    struct Status {public uint Type,State,Controls,Exit,Specific,Checkpoint,Hint;}
    static readonly CancellationTokenSource Stop=new();
    static readonly ControlCallback Control=code=>{
        if(code is 1 or 5) Stop.Cancel();
    };
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern bool StartServiceCtrlDispatcher([In] Entry[] table);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern IntPtr RegisterServiceCtrlHandler(string name,ControlCallback handler);
    [DllImport("advapi32.dll")]
    static extern bool SetServiceStatus(IntPtr handle,ref Status status);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern IntPtr RegisterEventSource(string? server,string source);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern bool ReportEvent(IntPtr h,ushort type,ushort category,uint id,IntPtr sid,ushort count,uint size,string[] data,IntPtr raw);
    [DllImport("advapi32.dll")]
    static extern bool DeregisterEventSource(IntPtr h);
    static bool retryOnly;
    static DateTime retryAt=DateTime.MaxValue;
    static int generated,sent;
    static DateTime? observed,submitted;
    static string previous="";
    static DateTime logged;
    static void Log(uint code,string details){
        var h=RegisterEventSource(null,ServiceName);
        if(h==IntPtr.Zero)return;
        try{ReportEvent(h,code==104?(ushort)2:(ushort)4,0,code,IntPtr.Zero,1,0,new[]{details},IntPtr.Zero);}
        finally{DeregisterEventSource(h);}
    }
    [SupportedOSPlatform("windows")]
    static void Loop(){
        var next=DateTime.UtcNow;
        var allowRequest=DateTime.MinValue;
        while(!Stop.IsCancellationRequested){
            try{
                using var machine=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(Root);
                using var state=Microsoft.Win32.Registry.CurrentUser.CreateSubKey(Root);
                var request=machine?.GetValue("Request") as string;
                bool immediate=DateTime.UtcNow>=allowRequest && Guid.TryParseExact(request,"D",out _) && request!=state.GetValue("Done") as string;
                if(machine?.GetValue("Retire") is 1 && machine.GetValue("Enabled") is 0){
                    if(System.Security.Cryptography.CngKey.Exists(Name)){
                        using var key=System.Security.Cryptography.CngKey.Open(Name);
                        key.Delete();
                    }
                    foreach(var field in new[]{"Grant","Handle","Queue","Voucher","Done"})state.DeleteValue(field,false);
                    state.SetValue("Retired",1);
                    return;
                }
                if(machine?.GetValue("Enabled") is 1 && (DateTime.UtcNow>=next||immediate||DateTime.UtcNow>=retryAt)){
                    var seconds=Math.Clamp(machine.GetValue("IntervalSeconds") as int? ?? 1800,10,86400);
                    retryOnly=!immediate && DateTime.UtcNow<next;
                    retryAt=DateTime.MaxValue;
                    generated=sent=0;
                    var watch=System.Diagnostics.Stopwatch.StartNew();
                    bool verbose=immediate||DateTime.UtcNow-logged>=TimeSpan.FromMinutes(5);
                    if(verbose)Log(101,"cycle=start");
                    string result="ok";
                    try{
                        if(Windows(true).GetAwaiter().GetResult()!=0)result="configuration";
                    }catch(OperationCanceledException) when(Stop.IsCancellationRequested){break;}
                    catch(OperationCanceledException){result="timeout";}
                    catch(HttpRequestException e){result=e.StatusCode.HasValue?"http_"+(int)e.StatusCode:e.HttpRequestError.ToString();}
                    catch(System.Security.Cryptography.CryptographicException){result="identity";}
                    catch{result="policy_or_enrollment";}
                    if(!retryOnly)next=DateTime.UtcNow.AddSeconds(generated>0?seconds:Math.Min(120,seconds));
                    if(immediate && observed.HasValue && generated>0)state.SetValue("Done",request!);
                    if(verbose||result!=previous){
                        Log(result=="ok"?102u:104u,$"cycle=end result={result} ms={watch.ElapsedMilliseconds} generated={generated} submitted={sent} lastObservation={observed:O} lastSubmission={submitted:O} next={next:O}");
                        previous=result;logged=DateTime.UtcNow;
                    }
                    if(immediate)allowRequest=DateTime.UtcNow.AddSeconds(10);
                }
            }catch{if(previous!="local"){Log(104,"result=local");previous="local";}}
            Stop.Token.WaitHandle.WaitOne(1000);
        }
    }
    [SupportedOSPlatform("windows")]
    static int Dispatch(){
        MainCallback start=(_,_)=>{
            var h=RegisterServiceCtrlHandler(ServiceName,Control);
            if(h==IntPtr.Zero)return;
            bool Report(uint phase,uint check=0){
                var status=new Status{Type=16,State=phase,Controls=phase==4?5u:0u,Checkpoint=check,Hint=check==0?0u:10000u};
                return SetServiceStatus(h,ref status);
            }
            if(!Report(2,1)||!Report(4))return;
            Log(100,"service=start");
            var loop=Task.Run(Loop);
            WaitHandle.WaitAny(new[]{Stop.Token.WaitHandle,((IAsyncResult)loop).AsyncWaitHandle});
            uint checkpoint=1;
            Report(3,checkpoint);
            Stop.Cancel();
            while(!loop.IsCompleted && !((IAsyncResult)loop).AsyncWaitHandle.WaitOne(2000))Report(3,++checkpoint);
            Log(103,"service=stop");
            Report(1);
        };
        bool ok=StartServiceCtrlDispatcher(new[]{new Entry{Name=ServiceName,Start=start},default});
        GC.KeepAlive(start);
        return ok?0:1;
    }
}
