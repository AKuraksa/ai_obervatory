using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static partial class Program {
    enum Health { Available, NotInstalled, Unsupported, AccessDenied, Partial, InvalidEvidence, Failure }
    delegate Health Provider(HashSet<Signal> output);
    static Health Check(Provider provider,HashSet<Signal> result){
        try{
            var found=new HashSet<Signal>();
            var status=provider(found);
            if(found.Any(s=>!Allowed(s)))return Health.InvalidEvidence;
            result.UnionWith(found);
            return status==Health.Available&&found.Count==0?Health.NotInstalled:status;
        }catch(OperationCanceledException){throw;}
        catch(UnauthorizedAccessException){return Health.AccessDenied;}
        catch(NotSupportedException){return Health.Unsupported;}
        catch(JsonException){return Health.InvalidEvidence;}
        catch{ return Health.Failure; }
    }
    static Signal Installed(string id)=>new("installed",id,"package","observed");
    static bool Clean(string path){
        if(!Regex.IsMatch(path,@"^[A-Za-z]:\\")||new DriveInfo(path[..3]).DriveType!=DriveType.Fixed)return false;
        var parts=new Stack<string>();
        for(string? p=path;p!=null;p=Path.GetDirectoryName(p))parts.Push(p);
        foreach(var p in parts)if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new UnauthorizedAccessException();
        return true;
    }
    static bool Optional(string path){
        try{return Clean(path);}
        catch(FileNotFoundException){return false;}
        catch(DirectoryNotFoundException){return false;}
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int GetPackagesByPackageFamily(string family,ref uint count,IntPtr names,ref uint length,IntPtr buffer);
    [SupportedOSPlatform("windows")]
    static Health Appx(HashSet<Signal> output){
        uint count=0,length=0;
        int code=GetPackagesByPackageFamily(Primary,ref count,IntPtr.Zero,ref length,IntPtr.Zero);
        if(code==122&&count>0&&length>0){output.Add(Installed("chatgpt-desktop"));return Health.Available;}
        return code switch{0 when count==0=>Health.NotInstalled,5=>Health.AccessDenied,_=>Health.Failure};
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(uint rights,bool inherit,uint processId);
    [DllImport("kernel32.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]
    static extern int GetPackageFamilyName(Microsoft.Win32.SafeHandles.SafeProcessHandle process,ref uint length,System.Text.StringBuilder family);
    [SupportedOSPlatform("windows")]
    static bool PrimaryProcess(uint pid){
        using var pins=Registry.LocalMachine.OpenSubKey(Root+@"\Publishers");
        if(pins?.GetValue("chatgpt-desktop")!=null)return false;
        using var process=OpenProcess(0x1000,false,pid);
        if(process.IsInvalid)return false;
        uint length=256;
        var family=new System.Text.StringBuilder((int)length);
        return GetPackageFamilyName(process,ref length,family)==0&&Eq(family.ToString(),Primary);
    }
    static bool PrimaryPath(string path)=>Regex.IsMatch(path,
        @"^[A-Za-z]:\\Program Files\\WindowsApps\\OpenAI\.Codex_\d+\.\d+\.\d+\.\d+_(x64|x86|arm64|neutral)__2p2nqsd0c76g0\\(?:app\\)?ChatGPT\.exe\z",
        RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    [SupportedOSPlatform("windows")]
    static bool Binary(string path,string name){
        if(!Eq(Path.GetFileName(path),name+".exe")||!Clean(path))return false;
        if(Eq(name,"ChatGPT")&&PrimaryPath(path)&&path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)+@"\WindowsApps\",StringComparison.OrdinalIgnoreCase))return Publisher(path,"chatgpt-desktop");
        var info=FileVersionInfo.GetVersionInfo(path);
        bool layout=path.EndsWith(@"\Programs\Ollama\"+name+".exe",StringComparison.OrdinalIgnoreCase)||
            path.EndsWith(@"\Program Files\Ollama\"+name+".exe",StringComparison.OrdinalIgnoreCase);
        if(layout&&Apps[name]=="ollama"&&string.IsNullOrEmpty(info.ProductName)&&string.IsNullOrEmpty(info.OriginalFilename))
            return Publisher(path,"ollama",true);
        return Publisher(path,Apps[name])&&Matches(name,info.ProductName,info.OriginalFilename,info.CompanyName,true,layout);
    }
    [SupportedOSPlatform("windows")]
    static Health Processes(HashSet<Signal> output,bool user){
        dynamic wmi=Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator",true)!)!;
        dynamic local=wmi.ConnectServer(".",@"root\cimv2");
        var filter="("+string.Join(" OR ",Apps.Keys.Select(x=>"Name='"+x+".exe'"))+")";
        if(user)filter+=" AND SessionId="+Process.GetCurrentProcess().SessionId;
        var health=Health.Available;
        foreach(dynamic row in local.ExecQuery("SELECT Name,ExecutablePath,ProcessId FROM Win32_Process WHERE "+filter)){
            Stop.Token.ThrowIfCancellationRequested();
            try{
                string? path=row.ExecutablePath;
                string name=Path.GetFileNameWithoutExtension((string)row.Name);
                if(Eq(name,"ChatGPT")&&PrimaryProcess((uint)row.ProcessId)){
                    output.Add(new("running","chatgpt-desktop","cim","inferred"));
                    continue;
                }
                if(path==null){health=Health.Partial;continue;}
                if(Binary(path,name))output.Add(new("running",Apps[name],"cim","inferred"));
                else health=Health.InvalidEvidence;
            }catch(UnauthorizedAccessException){health=Health.AccessDenied;}
            catch{health=Health.Partial;}
        }
        return health;
    }
    [SupportedOSPlatform("windows")]
    static Health Win32(HashSet<Signal> result,bool user){
        var hive=user?Registry.CurrentUser:Registry.LocalMachine;
        var status=Health.Available;
        foreach(var sub in new[]{@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"}){
            using var list=hive.OpenSubKey(sub);
            if(list==null)continue;
            foreach(var key in list.GetSubKeyNames()){
                Stop.Token.ThrowIfCancellationRequested();
                try{
                    using var item=list.OpenSubKey(key);
                    string? Field(string k)=>item?.GetValue(k,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if(Field("DisplayName") is not string label)continue;
                    if(Regex.IsMatch(label,@"\AOllama (version )?\d+\.\d+\.\d+\z",RegexOptions.IgnoreCase))label="ollama";
                    if(!Apps.TryGetValue(Regex.Replace(label,@" \(User\)$",""),out var app))continue;
                    if(app=="cursor" && !(Field("Publisher") is string pub && (Eq(pub,"Anysphere")||Eq(pub,"Anysphere, Inc.")))){
                        status=Health.InvalidEvidence;continue;
                    }
                    result.Add(Installed(app));
                }catch(UnauthorizedAccessException){status=Health.Partial;}
            }
        }
        return status;
    }
    static bool ReadManifest(string path,string expected,bool extension){
        if(!Optional(path))return false;
        using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(stream.Length is <=0 or >524288)throw new JsonException();
        var buffer=new byte[stream.Length];
        stream.ReadExactly(buffer);
        using var m=JsonDocument.Parse(buffer);
        return Manifest(m.RootElement,expected,extension);
    }
    static Health Packages(HashSet<Signal> result,string dir,bool ide){
        if(!Optional(dir))return Health.NotInstalled;
        Health status=Health.Available;
        foreach(var pair in ide?Plugins:Cli){
            Stop.Token.ThrowIfCancellationRequested();
            try{
                var paths=new List<string>{Path.Combine(dir,pair.Key)};
                if(ide&&pair.Key=="github.copilot-chat")paths.Add(Path.Combine(dir,"copilot-chat"));
                if(ide)paths.AddRange(Directory.EnumerateDirectories(dir,pair.Key+"-*").Take(12));
                foreach(var entry in paths){
                    var file=Path.Combine(entry,"package.json");
                    if(!Optional(file))continue;
                    if(!ReadManifest(file,pair.Key,ide)){status=Health.InvalidEvidence;continue;}
                    result.Add(ide?new("extension",pair.Value,"managed_extension","observed"):new("cli",pair.Value,"npm","observed"));
                }
            }catch(Exception e) when(e is not OperationCanceledException){status=e is UnauthorizedAccessException?Health.AccessDenied:Health.InvalidEvidence;}
        }
        return status;
    }
    [SupportedOSPlatform("windows")]
    static Health Managed(HashSet<Signal> result){
        using var packages=Registry.LocalMachine.OpenSubKey(Root+@"\Packages");
        foreach(var app in Apps.Values)if(packages?.GetValue(app) is 1)result.Add(Installed(app));
        using var extensions=Registry.LocalMachine.OpenSubKey(Root+@"\Extensions");
        foreach(var ext in Plugins.Values)if(extensions?.GetValue(ext) is 1)result.Add(new("extension",ext,"managed_extension","observed"));
        return Health.Available;
    }
    static string diagnostics="";
    [SupportedOSPlatform("windows")]
    static List<Signal> Probe()=>Observe(false);
    [SupportedOSPlatform("windows")]
    static List<Signal> Observe(bool user){
        var output=new HashSet<Signal>();
        var report=new List<string>();
        bool partial=false;
        void RunProvider(string name,Provider provider){
            Stop.Token.ThrowIfCancellationRequested();
            var state=Check(provider,output);
            report.Add(name+"="+state);
            partial|=state is not (Health.Available or Health.NotInstalled);
        }
        RunProvider("process",o=>Processes(o,user));
        RunProvider("uninstall",o=>Win32(o,user));
        string Folder(Environment.SpecialFolder f)=>Environment.GetFolderPath(f);
        var pf=Folder(Environment.SpecialFolder.ProgramFiles);
        var programs=user?Path.Combine(Folder(Environment.SpecialFolder.LocalApplicationData),"Programs"):pf;
        if(user){
            RunProvider("msix",Appx);
            RunProvider("profileIde",o=>Packages(o,Path.Combine(Folder(Environment.SpecialFolder.UserProfile),".vscode","extensions"),true));
            RunProvider("npmUser",o=>Packages(o,Path.Combine(Folder(Environment.SpecialFolder.ApplicationData),"npm","node_modules"),false));
        }else{
            RunProvider("managed",Managed);
            RunProvider("managedIde",o=>Packages(o,Path.Combine(Folder(Environment.SpecialFolder.CommonApplicationData),"AIObservatory","extensions"),true));
            RunProvider("sessions",MergeSessions);
        }
        RunProvider("npm",o=>Packages(o,Path.Combine(programs,"nodejs","node_modules"),false));
        RunProvider("builtin",o=>Packages(o,Path.Combine(programs,"Microsoft VS Code","resources","app","extensions"),true));
        foreach(var name in new[]{"Cursor","ollama","ollama app"}){
            RunProvider(name.Replace(" ",""),o=>{
                var path=Path.Combine(programs,name=="Cursor"?"Cursor":"Ollama",name+".exe");
                if(!Optional(path))return Health.NotInstalled;
                if(!Binary(path,name))return Health.InvalidEvidence;
                o.Add(Installed(Apps[name]));return Health.Available;
            });
        }
        sessionPartial=partial;
        diagnostics=string.Join(" ",report);
        if(!user)output.Add(new("coverage",partial?"partial":"available","probe","observed"));
        return output.ToList();
    }
    static bool ProviderTests(){
        var set=new HashSet<Signal>();
        using var cli=JsonDocument.Parse("""{"name":"@openai/codex","version":"1.0.0"}""");
        using var chat=JsonDocument.Parse("""{"publisher":"GitHub","name":"copilot-chat","version":"1.0.0"}""");
        if(!Manifest(cli.RootElement,"@openai/codex",false)||Manifest(cli.RootElement,"node",false)||
           !Manifest(chat.RootElement,"github.copilot-chat",true))return false;
        var absent=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString());
        if(OperatingSystem.IsWindows()&&Packages(set,absent,true)!=Health.NotInstalled)return false;
        return Matches("ollama app","Ollama",null,null,false,true)&&!Matches("ollama",null,null,null,false,true)&&
            Matches("Cursor","Grok Build","Cursor.exe","Anysphere",true)&&
            !Matches("Cursor","Grok Build","Cursor.exe","Anysphere",false)&&
            !Matches("Cursor","Grok Build","ping.exe","Anysphere",true)&&
            PrimaryPath(@"C:\Program Files\WindowsApps\OpenAI.Codex_26.1.1.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe")&&
            !PrimaryPath(@"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26_26.1.1.0_x64__3k8sg7r9htsxt\ChatGPT.exe")&&
            Apps["ollama"]==Apps["ollama app"]&&Plugins["github.copilot"]==Plugins["github.copilot-chat"]&&
            Check(_=>throw new UnauthorizedAccessException(),set)==Health.AccessDenied&&
            Check(_=>throw new IOException(),set)==Health.Failure&&
            Check(o=>{o.Add(Installed("cursor"));return Health.Available;},set)==Health.Available&&set.Count==1&&SessionTest();
    }
}
