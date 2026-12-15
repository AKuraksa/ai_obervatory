using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static partial class Program {
    static readonly Dictionary<string,string> Apps=new(StringComparer.OrdinalIgnoreCase){
        ["Cursor"]="cursor",["Windsurf"]="windsurf",["ollama"]="ollama",["ollama app"]="ollama",["LM Studio"]="lmstudio",
        ["GPT4All"]="gpt4all",["ChatGPT"]="chatgpt-desktop",["Claude"]="claude-desktop"};
    static readonly Dictionary<string,string> Plugins=new(StringComparer.OrdinalIgnoreCase){
        ["github.copilot-chat"]="github-copilot",["github.copilot"]="github-copilot",["saoudrizwan.claude-dev"]="cline",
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
    static bool Publisher(string path,string app,bool requirePin=false){
        using var pins=Registry.LocalMachine.OpenSubKey(Root+@"\Publishers");
        var pin=pins?.GetValue(app);
        if(pin==null && app!="cursor")return !requirePin;
        if(pin!=null && pin is not string)return false;
        var list=(pin as string)?.Split(',')??Array.Empty<string>();
        if(list.Length>3||list.Any(x=>!Regex.IsMatch(x,@"\A[a-fA-F0-9]{64}\z")))return false;
        using var signer=System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path);
        using var cert=new System.Security.Cryptography.X509Certificates.X509Certificate2(signer);
        if(app=="cursor"&&!Eq(cert.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName,false),"Anysphere, Inc."))return false;
        if(pin!=null&&!list.Contains(signer.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256),StringComparer.OrdinalIgnoreCase))return false;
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
    // Identity catalog 2026.12, shipped with the endpoint.
    const string Primary="OpenAI.Codex_2p2nqsd0c76g0";
    static bool Eq(string? x,string y)=>string.Equals(x,y,StringComparison.OrdinalIgnoreCase);
    static bool Matches(string name,string? product,string? original,string? company=null,bool trusted=false,bool layout=false){
        if(!Apps.TryGetValue(name,out var id))return false;
        if(id=="cursor")return trusted && (Eq(company,"Anysphere")||Eq(company,"Anysphere, Inc.")) &&
            (Eq(product,"Cursor")||Eq(product,"Grok Build")) && Eq(original,"Cursor.exe");
        if(id=="ollama")return layout && (Eq(product,"Ollama")||Eq(product,"Ollama App")||
            Eq(company,"Ollama")||Eq(company,"Ollama, Inc.")||Eq(original,name+".exe"));
        return Eq(product,name)&&(string.IsNullOrEmpty(original)||Eq(original,name+".exe")||Eq(original,"electron.exe"));
    }
    static bool Allowed(Signal s)=>s switch{
        ("running",var a,"cim","inferred")=>Apps.ContainsValue(a),
        ("cli",var tool,"npm","observed")=>Cli.ContainsValue(tool),
        ("installed",var a,"package","observed")=>Apps.ContainsValue(a),
        ("extension",var e,"managed_extension","observed")=>Plugins.ContainsValue(e),
        ("coverage","available" or "unsupported" or "partial","probe","observed")=>true,
        _=>false
    };
    record EntryData(Guid Id,DateTime At,Signal Data){
        public string Body()=>JsonSerializer.Serialize(new{v=2,id=Id,day=At.ToString("yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture),
            sensor=1,registry=1,kind=Data.Kind,service=Data.Service,source=Data.Source,confidence=Data.Confidence});
    }
    sealed class BackoffException:Exception{}
    static int labRetry;
    static string queueInfo="";
    class Batch {
        [System.Text.Json.Serialization.JsonIgnore]public int Overflow,Expired,Invalid;
        [System.Text.Json.Serialization.JsonIgnore]public bool Corrupt;
        public string Owner{get;set;}="";
        public int Attempt{get;set;}
        public DateTime Next{get;set;}
        public List<EntryData> Items{get;set;}=new();
        public void Add(EntryData e){
            if(!Allowed(e.Data))throw new InvalidOperationException();
            if(Items.Count>=256){Items.RemoveAt(0);Overflow++;}
            Items.Add(e);
        }
        public void Delay(DateTime now){
            Attempt=Math.Clamp(Attempt+1,1,9);
            double cap=5<<Attempt;
            if(labRetry is >=10 and <=60)cap=Math.Min(cap,labRetry);
            Next=now.AddSeconds(cap*(1+Random.Shared.NextDouble())/2);
        }
        public static Batch Decode(byte[]? bytes,string owner,DateTime now){
            if(bytes is {Length:>0 and <=131072}){
                try{
                    var b=JsonSerializer.Deserialize<Batch>(bytes)!;
                    if(b.Owner==owner && b.Attempt is >=0 and <=9 && b.Items.Count<=256 && b.Next<=now.AddHours(1)){
                        b.Invalid=b.Items.RemoveAll(e=>e==null||e.Id==Guid.Empty||e.At>now||!Allowed(e.Data));
                        b.Expired=b.Items.RemoveAll(e=>e.At<=now.AddDays(-1));
                        return b;
                    }
                }catch(Exception e) when(e is JsonException or NullReferenceException){}
            }
            return new Batch{Owner=owner,Corrupt=bytes!=null};
        }
    }
    [SupportedOSPlatform("windows")]
    static Batch Load(RegistryKey? key,string id,DateTime now)=>Batch.Decode(key?.GetValue("Queue") switch{null=>null,byte[] data=>data,_=>Array.Empty<byte>()},id,now);
    [SupportedOSPlatform("windows")]
    static void Save(RegistryKey key,string id,Batch b){
        if(b.Owner!=id)throw new InvalidOperationException();
        key.SetValue("Queue",JsonSerializer.SerializeToUtf8Bytes(b));
        queueInfo=$"pending={b.Items.Count} attempt={b.Attempt} nextRetry={(b.Next==default?"none":b.Next.ToString("O"))} overflow={b.Overflow} expired={b.Expired} invalid={b.Invalid} corrupt={b.Corrupt} discarded={(b.Corrupt?"indeterminate":(b.Overflow+b.Expired+b.Invalid).ToString())}";
        if(b.Corrupt||b.Overflow+b.Expired+b.Invalid>0){
            Log(104,"queue=recovery "+queueInfo);
            b.Corrupt=false;b.Overflow=b.Expired=b.Invalid=0;
        }
        retryAt=b.Items.Count==0?DateTime.MaxValue:b.Next;
    }
    static int SelfTest(){
        if(Matches("Cursor","Microsoft Windows","PING.EXE")||Matches("Other","Other",null)||!ProviderTests())return 1;
        var timer=Stopwatch.StartNew();using var proc=Process.GetCurrentProcess();var cpu=proc.TotalProcessorTime;
        var now=DateTime.UtcNow;
        using var example=JsonDocument.Parse("""{"name":"copilot","publisher":"github","version":"1.0.0"}""");
        if(!Manifest(example.RootElement,"github.copilot",true)||Manifest(example.RootElement,"continue.continue",true)||Manifest(example.RootElement,"node",false))return 1;
        var batch=new Batch{Owner="test"};
        labRetry=10;
        batch.Attempt=8;batch.Delay(now);
        if(batch.Next<=now||batch.Next>now.AddSeconds(10))return 1;
        labRetry=0;batch.Attempt=0;
        for(int i=0;i<500;i++)batch.Add(new(Guid.NewGuid(),now,new("running","cursor","cim","inferred")));
        batch.Delay(now);
        var bytes=JsonSerializer.SerializeToUtf8Bytes(batch);
        var copy=Batch.Decode(bytes,"test",now);
        if(batch.Overflow!=244||!Batch.Decode(new byte[]{1,2},"test",now).Corrupt||Batch.Decode(bytes,"test",now.AddDays(1)).Expired!=256||copy.Items.Count!=256||copy.Items[0].Body()!=batch.Items[0].Body()||copy.Next<=now||
           Batch.Decode(bytes,"other",now).Items.Count!=0||Batch.Decode(bytes,"test",now.AddDays(1)).Items.Count!=0)return 1;
        proc.Refresh();Console.WriteLine($"Queue fixture ms={timer.ElapsedMilliseconds} CPUms={(proc.TotalProcessorTime-cpu).TotalMilliseconds} RSS={proc.WorkingSet64}");
        Console.WriteLine($"Synthetic detection, queue cap, jitter, replay, identity isolation and expiry OK. Bytes={bytes.Length}");
        return 0;
    }
}
