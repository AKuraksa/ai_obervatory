using System.Runtime.InteropServices;
using System.Runtime.Versioning;
internal static partial class Program {
    const string ServiceName="AIObservatory";
    delegate void MainCallback(uint argc,IntPtr argv);
    delegate uint ControlCallback(uint code,uint type,IntPtr data,IntPtr context);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Entry {public string Name; public MainCallback Start;}
    [StructLayout(LayoutKind.Sequential)]
    struct Status {public uint Type,State,Controls,Exit,Specific,Checkpoint,Hint;}
    static readonly CancellationTokenSource Stop=new();
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool StartServiceCtrlDispatcher([In] Entry[] table);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr RegisterServiceCtrlHandlerEx(string name,ControlCallback handler,IntPtr context);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool SetServiceStatus(IntPtr handle,ref Status status);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr RegisterEventSource(string? server,string source);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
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
        if(h==IntPtr.Zero){Console.Error.WriteLine("Event source unavailable");return;}
        try{if(!ReportEvent(h,code==104?(ushort)2:(ushort)4,0,code,IntPtr.Zero,1,0,new[]{details},IntPtr.Zero))Console.Error.WriteLine("Event log write failed");}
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
                if(machine?.GetValue("Enabled") is not 1){enrolled=false;ClearSession();}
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
                    using var lab=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\ObservatoryLab22");
                    labRetry=lab!=null&&seconds==10?machine.GetValue("LabRetryCapSeconds") as int? ??0:0;
                    queueInfo="";diagnostics="";
                    using var process=System.Diagnostics.Process.GetCurrentProcess();
                    var cpu=process.TotalProcessorTime;
                    var watch=System.Diagnostics.Stopwatch.StartNew();
                    bool verbose=immediate||DateTime.UtcNow-logged>=TimeSpan.FromMinutes(5);
                    if(verbose)Log(101,"cycle=start");
                    string result="ok";
                    try{
                        if(Windows(true).GetAwaiter().GetResult()!=0)result="configuration";
                    }catch(OperationCanceledException) when(Stop.IsCancellationRequested){break;}
                    catch(OperationCanceledException){result="timeout";}
                    catch(BackoffException){result="retry_scheduled";}
                    catch(HttpRequestException e){result=e.StatusCode.HasValue?"http_"+(int)e.StatusCode:e.HttpRequestError!=HttpRequestError.Unknown?e.HttpRequestError.ToString():
                        e.GetBaseException() is System.Net.Sockets.SocketException se?"socket_"+se.SocketErrorCode:"transport_failure";}
                    catch(System.Security.Cryptography.CryptographicException){result="identity";}
                    catch{result="policy_or_enrollment";}
                    if(!retryOnly)next=DateTime.UtcNow.AddSeconds(generated>0?seconds:Math.Min(120,seconds));
                    if(immediate && observed.HasValue && generated>0)state.SetValue("Done",request!);
                    if(verbose||result!=previous||labRetry is >=10 and <=60){
                        Log(result=="ok"?102u:104u,$"cycle=end result={result} ms={watch.ElapsedMilliseconds} generated={generated} submitted={sent} lastObservation={observed:O} lastSubmission={submitted:O} next={next:O} CPUms={(process.TotalProcessorTime-cpu).TotalMilliseconds} RSS={process.WorkingSet64} acknowledged={sent} {queueInfo} {diagnostics}");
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
        int exit=0;
        MainCallback start=(_,_)=>{
            IntPtr h=IntPtr.Zero;
            object gate=new();
            using var requested=new ManualResetEvent(false);
            uint phase=0;
            bool Report(uint state,uint check=0){
                lock(gate){
                    if(phase==1)return false;
                    phase=state;
                    var status=new Status{Type=16,State=state,Controls=state==4?5u:0u,Checkpoint=check,
                        Hint=check==0?0u:10000u,Exit=state==1?(uint)exit:0u};
                    if(SetServiceStatus(h,ref status))return true;
                    exit=Marshal.GetLastWin32Error();
                    Log(104,$"scm=status phase={state} error={exit}");
                    return false;
                }
            }
            ControlCallback handle=(code,_,_,_)=>{
                if(code==4)return 0;
                if(code is not (1 or 5))return 120;
                lock(gate){
                    if(phase==4){Report(3,1);requested.Set();}
                    return 0;
                }
            };
            h=RegisterServiceCtrlHandlerEx(ServiceName,handle,IntPtr.Zero);
            if(h==IntPtr.Zero){exit=Marshal.GetLastWin32Error();Log(104,$"scm=register error={exit}");return;}
            try{
                if(!Report(2,1)||!Report(4))return;
                Log(100,"service=start");
                var loop=Task.Run(Loop);
                var receiver=Task.Run(Receive);
                WaitHandle.WaitAny(new WaitHandle[]{requested,((IAsyncResult)loop).AsyncWaitHandle,((IAsyncResult)receiver).AsyncWaitHandle});
                lock(gate){if(phase==4)Report(3,1);}
                var finished=Task.WhenAll(loop,receiver,Stop.CancelAsync());
                uint checkpoint=1;
                while(!finished.IsCompleted&&!((IAsyncResult)finished).AsyncWaitHandle.WaitOne(1500)){
                    if(checkpoint>=6){exit=1053;Log(104,"scm=shutdown_timeout");break;}
                    Report(3,++checkpoint);
                }
                if(finished.IsFaulted){exit=1064;Log(104,"scm=worker_failure");}
            }catch{exit=1064;Log(104,"scm=lifecycle_failure");}
            finally{
                Log(103,$"service=stop exit={exit}");
                Report(1);
                GC.KeepAlive(handle);
            }
        };
        bool ok=StartServiceCtrlDispatcher(new[]{new Entry{Name=ServiceName,Start=start},default});
        if(!ok){exit=Marshal.GetLastWin32Error();Log(104,$"scm=dispatch error={exit}");}
        GC.KeepAlive(start);
        return exit;
    }
}
