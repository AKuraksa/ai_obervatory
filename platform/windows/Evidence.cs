using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static partial class Program {
    static readonly Dictionary<string,string> Apps=new(StringComparer.OrdinalIgnoreCase){
        ["Cursor"]="cursor",["Windsurf"]="windsurf",["ollama"]="ollama",["LM Studio"]="lmstudio",
        ["GPT4All"]="gpt4all",["ChatGPT"]="chatgpt-desktop",["Claude"]="claude-desktop"};
    static readonly Dictionary<string,string> Plugins=new(StringComparer.OrdinalIgnoreCase){
        ["github.copilot"]="github-copilot",["saoudrizwan.claude-dev"]="cline",
        ["continue.continue"]="continue",["rooveterinaryinc.roo-cline"]="roo-code"};
    static readonly Dictionary<string,string> Cli=new(){
        ["@openai/codex"]="codex",["@google/gemini-cli"]="gemini-cli",["@anthropic-ai/claude-code"]="claude-code"};
    static bool Manifest(JsonElement m,string expected,bool extension){
        if(!m.TryGetProperty("version",out var version)||!Regex.IsMatch(version.GetString()??"", @"^\d+\.\d+\.\d+([+-][A-Za-z0-9.-]+)?$"))return false;
        string? value=m.GetProperty("name").GetString();
        if(extension)value=m.GetProperty("publisher").GetString()+"."+value;
        return expected.Equals(value,StringComparison.OrdinalIgnoreCase);
    }
    // Local publisher pins are optional. A mismatch never falls back to metadata.
    [SupportedOSPlatform("windows")]
    static bool Publisher(string path,string app){
        using var pins=Registry.LocalMachine.OpenSubKey(Root+@"\Publishers");
        var pin=pins?.GetValue(app);
        if(pin==null)return true;
        if(pin is not string expected)return false;
        var list=expected.Split(',');
        if(list.Length>3||list.Any(x=>!Regex.IsMatch(x,@"\A[a-fA-F0-9]{64}\z")))return false;
        using var signer=System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path);
        if(!list.Contains(signer.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256),StringComparer.OrdinalIgnoreCase))return false;
        var file=new TrustFile{Size=(uint)System.Runtime.InteropServices.Marshal.SizeOf<TrustFile>(),Path=path};
        var ptr=System.Runtime.InteropServices.Marshal.AllocHGlobal((int)file.Size);
        System.Runtime.InteropServices.Marshal.StructureToPtr(file,ptr,false);
        try{
            var data=new TrustData{Size=(uint)System.Runtime.InteropServices.Marshal.SizeOf<TrustData>(),Ui=2,Choice=1,File=ptr,Flags=0x1040};
            var action=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            return WinVerifyTrust(new IntPtr(-1),ref action,ref data)==0;
        }finally{
            System.Runtime.InteropServices.Marshal.DestroyStructure<TrustFile>(ptr);
            System.Runtime.InteropServices.Marshal.FreeHGlobal(ptr);
        }
    }
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential,CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    struct TrustFile{public uint Size;public string Path;public IntPtr Handle,Subject;}
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    struct TrustData{public uint Size;public IntPtr Policy,Sip;public uint Ui,Revocation,Choice;public IntPtr File;public uint State;public IntPtr StateData,Url;public uint Flags,Context;public IntPtr Settings;}
    [System.Runtime.InteropServices.DllImport("wintrust.dll",ExactSpelling=true)]
    static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);
    static bool Matches(string name,string? product,string? original){
        return Apps.ContainsKey(name) && string.Equals(name,product,StringComparison.OrdinalIgnoreCase)
            && (string.IsNullOrEmpty(original)||string.Equals(name+".exe",original,StringComparison.OrdinalIgnoreCase)
                ||string.Equals(original,"electron.exe",StringComparison.OrdinalIgnoreCase));
    }
    static bool Allowed(Signal s)=>s switch{
        ("running",var a,"cim","inferred")=>Apps.ContainsValue(a),
        ("cli",var tool,"npm","observed")=>Cli.ContainsValue(tool),
        ("installed",var a,"package","observed")=>Apps.ContainsValue(a),
        ("extension",var e,"managed_extension","observed")=>Plugins.ContainsValue(e),
        ("coverage","available" or "unsupported" or "partial","probe","observed")=>true,
        _=>false
    };
    [SupportedOSPlatform("windows")]
    static List<Signal> Probe(){
        var result=new HashSet<Signal>();
        bool partial=false,available=false;
        try{
            dynamic wmi=Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator",true)!)!;
            dynamic local=wmi.ConnectServer(".",@"root\cimv2");
            var filter=string.Join(" OR ",Apps.Keys.Select(x=>"Name='"+x+".exe'"));
            foreach(dynamic row in local.ExecQuery("SELECT Name,ExecutablePath FROM Win32_Process WHERE "+filter)){
                Stop.Token.ThrowIfCancellationRequested();
                try{
                    string? path=row.ExecutablePath;
                    string name=Path.GetFileNameWithoutExtension((string)row.Name);
                    if(path==null||!Regex.IsMatch(path,@"^[A-Za-z]:\\")||!string.Equals(Path.GetFileName(path),name+".exe",StringComparison.OrdinalIgnoreCase)
                       ||new DriveInfo(path[..3]).DriveType!=DriveType.Fixed){partial=true;continue;}
                    var info=FileVersionInfo.GetVersionInfo(path);
                    if(Matches(name,info.ProductName,info.OriginalFilename)&&Publisher(path,Apps[name]))result.Add(new("running",Apps[name],"cim","inferred"));
                    else partial=true;
                }catch{partial=true;}
            }
            available=true;
        }catch{partial=true;}
        void Inventory(RegistryKey hive,string prefix){
            foreach(var sub in new[]{@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"}){
                try{
                    using var list=hive.OpenSubKey(prefix+sub);
                    if(list==null)continue;
                    foreach(var key in list.GetSubKeyNames()){
                        Stop.Token.ThrowIfCancellationRequested();
                        using var item=list.OpenSubKey(key);
                        if(item?.GetValue("DisplayName",null,RegistryValueOptions.DoNotExpandEnvironmentNames) is string label &&
                           Apps.TryGetValue(Regex.Replace(label,@" \(User\)$",""),out var app))
                            result.Add(new("installed",app,"package","observed"));
                    }
                }catch{partial=true;}
            }
        }
        Inventory(Registry.LocalMachine,"");
        try{
            foreach(var hive in Registry.Users.GetSubKeyNames().Where(n=>n.StartsWith("S-1-5-21-")&&!n.EndsWith("_Classes")))
                Inventory(Registry.Users,hive+@"\");
            foreach(var pair in Cli){
                var file=new FileInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"nodejs","node_modules",pair.Key,"package.json"));
                if(!file.Exists||file.Length>131072||((file.Attributes|file.Directory!.Attributes)&FileAttributes.ReparsePoint)!=0)continue;
                using var package=JsonDocument.Parse(File.ReadAllBytes(file.FullName));
                if(Manifest(package.RootElement,pair.Key,false))result.Add(new("cli",pair.Value,"npm","observed"));
            }
            using var packages=Registry.LocalMachine.OpenSubKey(Root+@"\Packages");
            foreach(var app in Apps.Values)if(packages?.GetValue(app) is 1)result.Add(new("installed",app,"package","observed"));
            using var extensions=Registry.LocalMachine.OpenSubKey(Root+@"\Extensions");
            foreach(var ext in Plugins.Values)if(extensions?.GetValue(ext) is 1)result.Add(new("extension",ext,"managed_extension","observed"));
            foreach(var dir in new[]{Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"AIObservatory","extensions"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),".vscode","extensions")}){
                if(!Directory.Exists(dir)){partial=true;continue;}
                if((File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0){partial=true;continue;}
                foreach(var plugin in Plugins){
                    foreach(var entry in Directory.EnumerateDirectories(dir,plugin.Key+"-*").Take(10)){
                        var file=new FileInfo(Path.Combine(entry,"package.json"));
                        if(!file.Exists||file.Length>524288||((file.Attributes|file.Directory!.Attributes)&FileAttributes.ReparsePoint)!=0)continue;
                        using var meta=JsonDocument.Parse(File.ReadAllBytes(file.FullName));
                        if(Manifest(meta.RootElement,plugin.Key,true))result.Add(new("extension",plugin.Value,"managed_extension","observed"));
                    }
                }
            }
        }catch{partial=true;}
        result.Add(new("coverage",!available?"unsupported":partial?"partial":"available","probe","observed"));
        return result.ToList();
    }

    record EntryData(Guid Id,DateTime At,Signal Data){
        public string Body()=>JsonSerializer.Serialize(new{v=2,id=Id,day=At.ToString("yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture),
            sensor=1,registry=1,kind=Data.Kind,service=Data.Service,source=Data.Source,confidence=Data.Confidence});
    }
    class Batch {
        public string Owner{get;set;}="";
        public int Attempt{get;set;}
        public DateTime Next{get;set;}
        public List<EntryData> Items{get;set;}=new();
        public void Add(EntryData e){
            if(!Allowed(e.Data))throw new InvalidOperationException();
            if(Items.Count>=256)Items.RemoveAt(0);
            Items.Add(e);
        }
        public void Delay(DateTime now){
            Attempt=Math.Clamp(Attempt+1,1,9);
            Next=now.AddSeconds((5<<Attempt)*Random.Shared.NextDouble()/2+(5<<Attempt)/2);
        }
        public static Batch Decode(byte[]? bytes,string owner,DateTime now){
            if(bytes is {Length:>0 and <=131072}){
                try{
                    var b=JsonSerializer.Deserialize<Batch>(bytes)!;
                    if(b.Owner==owner && b.Items.Count<=256 && b.Next<=now.AddHours(1)){
                        b.Items.RemoveAll(e=>e.At>now||e.At<=now.AddDays(-1)||!Allowed(e.Data));
                        return b;
                    }
                }catch(Exception e) when(e is JsonException or NullReferenceException){}
            }
            return new Batch{Owner=owner};
        }
    }
    [SupportedOSPlatform("windows")]
    static Batch Load(RegistryKey? key,string id,DateTime now)=>Batch.Decode(key?.GetValue("Queue") as byte[],id,now);
    [SupportedOSPlatform("windows")]
    static void Save(RegistryKey key,string id,Batch b){
        if(b.Owner!=id)throw new InvalidOperationException();
        key.SetValue("Queue",JsonSerializer.SerializeToUtf8Bytes(b));
        retryAt=b.Items.Count==0?DateTime.MaxValue:b.Next;
    }
    static int SelfTest(){
        if(Matches("Cursor","Microsoft Windows","PING.EXE")||Matches("Other","Other",null)||!Matches("Cursor","Cursor","Cursor.exe"))return 1;
        var now=DateTime.UtcNow;
        using var example=JsonDocument.Parse("""{"name":"copilot","publisher":"github","version":"1.0.0"}""");
        if(!Manifest(example.RootElement,"github.copilot",true)||Manifest(example.RootElement,"continue.continue",true)||Manifest(example.RootElement,"node",false))return 1;
        var batch=new Batch{Owner="test"};
        for(int i=0;i<500;i++)batch.Add(new(Guid.NewGuid(),now,new("running","cursor","cim","inferred")));
        batch.Delay(now);
        var bytes=JsonSerializer.SerializeToUtf8Bytes(batch);
        var copy=Batch.Decode(bytes,"test",now);
        if(copy.Items.Count!=256||copy.Items[0].Body()!=batch.Items[0].Body()||copy.Next<=now||
           Batch.Decode(bytes,"other",now).Items.Count!=0||Batch.Decode(bytes,"test",now.AddDays(1)).Items.Count!=0)return 1;
        Console.WriteLine($"Synthetic detection, queue cap, jitter, replay, identity isolation and expiry OK. Bytes={bytes.Length}");
        return 0;
    }
}
