using Microsoft.Win32;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Runtime.Versioning;

internal static partial class Program {
    const string Root = @"SOFTWARE\AIObservatory";
    const string Name = "AIObservatory-Endpoint-v2";
    record Policy(string Audit, string Issuer, string Authority);
    record Signal(string Kind, string Service, string Source, string Confidence);

    static async Task<int> Main(string[] args) {
        try {
            if (args is ["--synthetic"]) {
                // In-memory lab identity and fixed evidence. No operating system inventory.
                var p = new Policy(Env("OBS_AUDIT"), Env("OBS_ISSUER"), Env("OBS_AUTHORITY"));
                if (!new Uri(p.Audit).IsLoopback || !new Uri(p.Issuer).IsLoopback) return 2;
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                await Run(p,key,()=>true,()=>new []{new Signal("running","cursor","cim","inferred")},
                    Env("OBS_VOUCHER"),null,_=>{},Env("OBS_LAB_CA"));
                Console.WriteLine("Synthetic endpoint sample accepted");
                return 0;
            }
            if (!OperatingSystem.IsWindows()) return 2;
            if(args is ["--service"])return Dispatch();
            if (args is ["--remove-key"]) {
                if (CngKey.Exists(Name)) CngKey.Open(Name).Delete();
                using var state=Registry.CurrentUser.OpenSubKey(Root,true);
                state?.DeleteValue("Grant",false);
                state?.DeleteValue("Voucher",false);
                return 0;
            }
            if(args.Length!=0)return 2;
            return await Windows();
        } catch(Exception error) {
            if(args is ["--synthetic"]) {
                var cause=error.GetBaseException();
                Console.Error.WriteLine(cause.GetType().Name+" "+cause.HResult.ToString("X"));
                if(cause is System.ComponentModel.Win32Exception win)Console.Error.WriteLine(win.NativeErrorCode.ToString("X"));
            }
            Console.Error.WriteLine("Observation unavailable. Check authorization, registration and TLS.");return 1;
        }
    }
    static string Env(string key)=>Environment.GetEnvironmentVariable(key)??throw new InvalidOperationException();
    [SupportedOSPlatform("windows")]
    static Policy? ReadPolicy() {
        using var machine=Registry.LocalMachine.OpenSubKey(Root);
        if (machine?.GetValue("Enabled") is not 1) return null;
        string Read(string field)=>machine.GetValue(field) as string??throw new InvalidOperationException();
        return new Policy(Read("Audit"),Read("Issuer"),Read("Authority"));
    }
    [SupportedOSPlatform("windows")]
    static async Task<int> Windows(bool service=false){
        var p=ReadPolicy();
        if(p==null)return 0;
        using var state=service?Registry.CurrentUser.CreateSubKey(Root):Registry.CurrentUser.OpenSubKey(Root,true);
        if(state==null)return 0;
        using var bootstrap=service?Registry.LocalMachine.OpenSubKey(Root+@"\Bootstrap"):null;
        var ticket=(service?bootstrap:state)?.GetValue("Voucher") as string;
        var grant=state.GetValue("Grant") as string;
        if(ticket==null&&grant==null)return 0;
        using var k=CngKey.Exists(Name)?CngKey.Open(Name):CngKey.Create(CngAlgorithm.ECDsaP256,Name,
            new CngKeyCreationParameters{ExportPolicy=CngExportPolicies.None,KeyUsage=CngKeyUsages.Signing});
        if(k.ExportPolicy!=CngExportPolicies.None)return 2;
        using var key=new ECDsaCng(k);
        await Run(p,key,()=>ReadPolicy()==p,Probe,ticket,grant,s=>{
            state.SetValue("Grant",s);
            state.DeleteValue("Voucher",false);
            if(service)state.SetValue("Handle",Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo())).ToLowerInvariant());
        });
        return 0;
    }
    [SupportedOSPlatform("windows")]
    static List<Signal> Probe(){
        var apps=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase){
            ["Cursor.exe"]="cursor",["Windsurf.exe"]="windsurf",["ollama.exe"]="ollama",
            ["LM Studio.exe"]="lmstudio",["GPT4All.exe"]="gpt4all",["ChatGPT.exe"]="chatgpt-desktop",["Claude.exe"]="claude-desktop"};
        List<Signal> result=new();
        try {
            dynamic wmi=Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator",true)!)!;
            dynamic local=wmi.ConnectServer(".",@"root\cimv2");
            var filter=string.Join(" OR ",apps.Keys.Select(x=>"Name='"+x+"'"));
            HashSet<string> present=new();
            foreach(dynamic row in local.ExecQuery("SELECT Name FROM Win32_Process WHERE "+filter))
                if(apps.TryGetValue((string)row.Name,out string? app))present.Add(app);
            result.Add(new("coverage","available","probe","observed"));
            foreach(var app in present)result.Add(new("running",app,"cim","inferred"));
        }catch{result.Add(new("coverage","unsupported","probe","observed"));}
        using var packages=Registry.LocalMachine.OpenSubKey(Root+@"\Packages");
        foreach(var app in apps.Values)if(packages?.GetValue(app) is 1)result.Add(new("installed",app,"package","observed"));
        using var extensions=Registry.LocalMachine.OpenSubKey(Root+@"\Extensions");
        foreach(var ext in new[]{"github-copilot","cline","continue","roo-code"})
            if(extensions?.GetValue(ext) is 1)result.Add(new("extension",ext,"managed_extension","observed"));
        return result;
    }
    static async Task Run(Policy p,ECDsa signing,Func<bool> enabled,Func<IEnumerable<Signal>> collect,
        string? ticket,string? grant,Action<string> save,string? testCa=null) {
        foreach(string value in new[]{p.Audit,p.Issuer}) {
            var u=new Uri(value);
            if(u.Scheme!="https"||value!="https://"+u.Authority||u.UserInfo.Length!=0)throw new InvalidOperationException();
        }
        if(p.Audit==p.Issuer)throw new InvalidOperationException();
        using var handler=new SocketsHttpHandler{AllowAutoRedirect=false,UseCookies=false,MaxResponseDrainSize=0};
        if(testCa==null)handler.SslOptions.CertificateRevocationCheckMode=X509RevocationMode.Online;
        if(testCa!=null){
            var policy=new X509ChainPolicy{TrustMode=X509ChainTrustMode.CustomRootTrust};
            policy.CustomTrustStore.Add(X509Certificate2.CreateFromPem(File.ReadAllText(testCa)));
            handler.SslOptions.CertificateChainPolicy=policy;
            handler.SslOptions.RemoteCertificateValidationCallback=(_,_,chain,errors)=>{
                Console.Error.WriteLine(errors.ToString());
                if(chain!=null)foreach(var status in chain.ChainStatus)Console.Error.WriteLine(status.Status.ToString());
                return errors==System.Net.Security.SslPolicyErrors.None;
            };
        }
        using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(8),MaxResponseContentBufferSize=1024};
        var pub=signing.ExportSubjectPublicKeyInfo();
        var id=Convert.ToHexString(SHA256.HashData(pub)).ToLowerInvariant();
        var spki=Convert.ToBase64String(pub);
        using var anchor=ECDsa.Create();
        anchor.ImportSubjectPublicKeyInfo(Convert.FromBase64String(p.Authority),out _);
        string Sign(string text)=>Convert.ToBase64String(signing.SignData(Encoding.UTF8.GetBytes(text),HashAlgorithmName.SHA256));
        if(grant==null){
            if(!Regex.IsMatch(ticket??"",@"\A[0-9a-f]{64}\z"))throw new InvalidOperationException();
            var req=JsonSerializer.Serialize(new{token=ticket,spki,proof=Sign("obs-proof-v1|"+ticket)});
            using var msg=new StringContent(req,Encoding.UTF8,"application/json");
            using var response=await http.PostAsync(p.Issuer+"/enroll",msg);
            if(response.StatusCode!=HttpStatusCode.OK)throw new InvalidOperationException();
            using var doc=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            grant=doc.RootElement.GetProperty("grant").GetString();
        }
        if(grant==null||!anchor.VerifyData(Encoding.UTF8.GetBytes("obs-enroll-v1|endpoint|"+id),
            Convert.FromBase64String(grant),HashAlgorithmName.SHA256))throw new InvalidOperationException();
        if(!enabled())return;
        save(grant);
        foreach(var s in collect()){
            if(!enabled())return;
            var body=JsonSerializer.Serialize(new{v=2,id=Guid.NewGuid(),day=DateTime.UtcNow.ToString("yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture),
              sensor=1,registry=1,kind=s.Kind,service=s.Service,source=s.Source,confidence=s.Confidence});
            using var req=new HttpRequestMessage(HttpMethod.Post,p.Audit+"/events");
            req.Content=new StringContent(body,Encoding.UTF8,"application/json");
            req.Headers.Add("X-Key",id);req.Headers.Add("X-Public",spki);req.Headers.Add("X-Scope","endpoint");
            req.Headers.Add("X-Grant",grant);req.Headers.Add("X-Signature",Sign(body));
            using var res=await http.SendAsync(req,HttpCompletionOption.ResponseHeadersRead);
            if(res.StatusCode!=HttpStatusCode.NoContent)throw new InvalidOperationException();
        }
    }
}
