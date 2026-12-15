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
    static string? announced;
    static DateTime refresh;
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
            if(args is ["--self-test"])return SelfTest();
            if (!OperatingSystem.IsWindows()) return 2;
            if(args is ["--user"])return await Session();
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
        if(ticket==null&&grant==null)return 2;
        if(grant!=null&&!CngKey.Exists(Name))return 2;
        using var k=CngKey.Exists(Name)?CngKey.Open(Name):CngKey.Create(CngAlgorithm.ECDsaP256,Name,
            new CngKeyCreationParameters{ExportPolicy=CngExportPolicies.None,KeyUsage=CngKeyUsages.Signing});
        if(k.ExportPolicy!=CngExportPolicies.None)return 2;
        using var key=new ECDsaCng(k);
        await Run(p,key,()=>!Stop.IsCancellationRequested&&ReadPolicy()==p,Probe,ticket,grant,s=>{
            state.SetValue("Grant",s);
            enrolled=service;
            state.DeleteValue("Voucher",false);
            if(service)state.SetValue("Handle",Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo())).ToLowerInvariant());
        },queue:service?state:null);
        return 0;
    }
    static async Task Run(Policy p,ECDsa signing,Func<bool> enabled,Func<IEnumerable<Signal>> collect,
        string? ticket,string? grant,Action<string> save,string? testCa=null,RegistryKey? queue=null) {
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
        if(!enabled())return;
        if(grant==null){
            if(!Regex.IsMatch(ticket??"",@"\A[0-9a-f]{64}\z"))throw new InvalidOperationException();
            var req=JsonSerializer.Serialize(new{token=ticket,spki,proof=Sign("obs-proof-v1|"+ticket)});
            using var msg=new StringContent(req,Encoding.UTF8,"application/json");
            using var response=await http.PostAsync(p.Issuer+"/enroll",msg,Stop.Token);
            if(response.StatusCode!=HttpStatusCode.OK)throw new HttpRequestException("Enrollment",null,response.StatusCode);
            using var doc=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            grant=doc.RootElement.GetProperty("grant").GetString();
        }
        if(grant==null||!anchor.VerifyData(Encoding.UTF8.GetBytes("obs-enroll-v1|endpoint|"+id),
            Convert.FromBase64String(grant),HashAlgorithmName.SHA256))throw new InvalidOperationException();
        if(!enabled())return;
        save(grant);
        var now=DateTime.UtcNow;
        var pending=OperatingSystem.IsWindows()?Load(queue,id,now):new Batch();
        if(!enabled())return;
        if(!retryOnly){
            foreach(var s in collect()){
                if(!enabled())return;
                generated++;
                pending.Add(new EntryData(Guid.NewGuid(),now,s));
            }
            observed=DateTime.UtcNow;
        }
        void Persist(){
            if(OperatingSystem.IsWindows() && queue!=null && enabled())Save(queue,id,pending);
        }
        Persist();
        if(pending.Next>now)throw new BackoffException();
        for(int i=0;i<32 && pending.Items.Count>0;i++){
            if(!enabled())return;
            var body=pending.Items[0].Body();
            using var req=new HttpRequestMessage(HttpMethod.Post,p.Audit+"/events");
            req.Content=new StringContent(body,Encoding.UTF8,"application/json");
            req.Headers.Add("X-Key",id);req.Headers.Add("X-Public",spki);req.Headers.Add("X-Scope","endpoint");
            req.Headers.Add("X-Grant",grant);req.Headers.Add("X-Signature",Sign(body));
            // Administrative inventory travels separately from normalized event fields.
            var hostname=testCa!=null?"LAB-PC-017":queue!=null?Environment.MachineName:"";
            var announce=(hostname!=announced||now>=refresh)&&Regex.IsMatch(hostname,@"\A(?=.*[A-Za-z])[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z");
            if(announce){
                var stamp=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
                req.Headers.Add("X-Node",hostname);
                req.Headers.Add("X-Node-Time",stamp);
                req.Headers.Add("X-Node-Proof",Sign($"obs-node-v1|{pending.Items[0].Id}|{stamp}|{hostname}"));
            }
            try{
                using var res=await http.SendAsync(req,HttpCompletionOption.ResponseHeadersRead,Stop.Token);
                if(res.StatusCode!=HttpStatusCode.NoContent)throw new HttpRequestException("Rejected",null,res.StatusCode);
                if(announce){announced=hostname;refresh=now.AddDays(1);}
                pending.Items.RemoveAt(0);
                pending.Attempt=0;
                pending.Next=default;
                sent++;submitted=DateTime.UtcNow;
            }catch{
                if(!Stop.IsCancellationRequested)pending.Delay(DateTime.UtcNow);
                throw;
            }finally{Persist();}
        }
    }
}
