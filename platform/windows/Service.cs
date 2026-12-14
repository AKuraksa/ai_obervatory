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
    static readonly ManualResetEvent Stopping=new(false);
    static readonly ControlCallback Control=code=>{if(code==1||code==5)Stopping.Set();};
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern bool StartServiceCtrlDispatcher([In] Entry[] table);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern IntPtr RegisterServiceCtrlHandler(string name,ControlCallback handler);
    [DllImport("advapi32.dll")]
    static extern bool SetServiceStatus(IntPtr handle,ref Status status);
    [SupportedOSPlatform("windows")]
    static int Dispatch(){
        MainCallback start=(_,_)=>{
            var h=RegisterServiceCtrlHandler(ServiceName,Control);
            if(h==IntPtr.Zero)return;
            var status=new Status{Type=16,State=4,Controls=5};
            if(!SetServiceStatus(h,ref status))return;
            while(!Stopping.WaitOne(Random.Shared.Next(1000,15000))){
                var ok=false;
                try{ok=Windows(true).GetAwaiter().GetResult()==0;}catch(Exception){/* fail closed and retry later */}
                if(Stopping.WaitOne(TimeSpan.FromMinutes(ok?30:2)))break;
            }
            status.State=1;status.Controls=0;SetServiceStatus(h,ref status);
        };
        return StartServiceCtrlDispatcher(new[]{new Entry{Name=ServiceName,Start=start},default})?0:1;
    }
}
