const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),https=require('node:https');
const {start}=require('../dist/main'),{Store}=require('../dist/store');
const issuer=require('../issuer.cjs'),{authenticate,normalize}=require('../protocol.cjs');
const build=require('../package-sensor.cjs');
const random=()=>crypto.randomBytes(32).toString('hex');
const day=new Date().toISOString().slice(0,10);
function request(port,ca,route,data,headers={}){
  return new Promise((ok,no)=>{
    const req=https.request({hostname:'127.0.0.1',port,path:route,ca,method:data?'POST':'GET',headers:{'content-type':'application/json',...headers}},res=>{
      let body='';res.on('data',b=>body+=b);res.on('end',()=>ok([res.statusCode,body]));
    });req.on('error',no);req.end(data);
  });
}
function client(){
 const pair=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const sign=data=>crypto.sign('sha256',Buffer.from(data),{key:pair.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
 const spki=pair.publicKey.export({format:'der',type:'spki'}).toString('base64');
 return {spki,sign,proof:token=>({token,spki,proof:sign('obs-proof-v1|'+token)})};
}
test('closed signals and forbidden cross-module promotion',()=>{
 for(const [kind,source,confidence,service] of [['running','cim','inferred','cursor'],['installed','package','observed','ollama'],['extension','managed_extension','observed','cline'],['coverage','probe','observed','unsupported']]){
  const e={kind,source,confidence,service,v:2,sensor:1,registry:1,id:crypto.randomUUID(),day};
  assert(normalize(e,'endpoint'));assert(!normalize(e,'local'));
  for(const key of ['path','name','prompt','user','args','pid','clipboard','domain','text'])assert(!normalize({...e,[key]:random()},'endpoint'));
  assert(!normalize({...e,service:'node'},'endpoint'));
 }
 const src=['Program','Evidence','Service','Sessions','Providers'].map(n=>fs.readFileSync(path.join(__dirname,'../windows/'+n+'.cs'),'utf8')).join('\n');
 assert.doesNotMatch(src.match(/public string Body\(\)[\s\S]+?;\n/)[0],/ExecutablePath|ProcessId|pid|path|filename|publisher|user|session/i);
 assert.match(src,/SELECT Name,ExecutablePath,ProcessId FROM Win32_Process WHERE "\+filter/);
 assert.match(src,/Apps\.Keys\.Select/);
 assert.match(src,/Eq\(name,"ChatGPT"\)&&PrimaryProcess\(\(uint\)row.ProcessId\)/);
 assert.doesNotMatch(src,/Registry\.Users|GetProcesses\(|GetCommandLineArgs|GetEnvironmentVariables\(|TcpListener|HttpListener/);
 assert.doesNotMatch(src,/Get-Process|Get-ChildItem|CommandLine|SELECT \* FROM Win32_Process|Get-Clipboard|Invoke-Expression/i);
});
test('HTTPS registration, admission, restart, replay, RBAC, revocation and burst',async t=>{
 const temp=fs.mkdtempSync(path.join(os.tmpdir(),'obs-test-')),authority=path.join(temp,'issuer');
 const anchor=issuer.init(authority),admin=random(),viewer=random(),c=client();
 const crl=require('node:http').createServer((req,res)=>{
   if(req.url!=='/lab.crl')return res.writeHead(404).end();
   res.writeHead(200,{'Content-Type':'application/pkix-crl'}).end(tls.crl);
 });
 crl.listen(0,'127.0.0.1');await require('node:events').once(crl,'listening');t.after(()=>crl.close());
 const tls=require('../../tests/tls.cjs')(crl.address().port),ca=tls.ca;
 const ra=issuer.listener(authority,tls.server);ra.listen(0,'127.0.0.1');await require('node:events').once(ra,'listening');
 let api;
 const boot=()=>start(new Store(undefined,path.join(temp,'db')),anchor,admin,viewer,tls.server,0,0);
 t.after(async()=>{ra.close();if(api)await api.close();fs.rmSync(temp,{recursive:true,force:true})});
 const token=issuer.issue(authority,'local');
 const register=x=>request(ra.address().port,ca,'/enroll',JSON.stringify(x));
 const [code,raw]=await register(c.proof(token));assert.equal(code,200);
 const {grant,id}=JSON.parse(raw);
 assert.equal((await register(client().proof(token)))[0],403);
 assert.equal((await register(c.proof(random())))[0],403);
 api=await boot();
 const audit='https://127.0.0.1:'+api.port;
 build(path.join(temp,'sensor'),audit,'https://127.0.0.1:'+ra.address().port,anchor,'local',token,true);
 const management=(route,k,method='GET')=>fetch('http://127.0.0.1:'+api.management+route,{method,headers:{authorization:'Bearer '+k}});
 const report=async(k=viewer)=>(await management('/report',k)).json();
 const visit={v:1,sensor:1,registry:1,id:crypto.randomUUID(),day,kind:'visit',source:'document',confidence:'observed',service:'chatgpt'};
 const send=(e,h={})=>{
   const body=typeof e==='string'?e:JSON.stringify(e);
   return request(api.port,ca,'/events',body,{'x-public':c.spki,'x-key':id,'x-grant':grant,'x-scope':'local','x-signature':c.sign(body),...h});
 };
 assert.deepEqual(await request(api.port,ca,'/ready'),[204,'']);
 await assert.rejects(request(api.port,undefined,'/ready'));
 assert.deepEqual(await send(visit),[204,'']);
 assert.deepEqual(await send({...visit,service:'claude'}),[409,'']);
 assert.deepEqual(await send(visit,{'x-signature':grant}),[401,'']);
 assert.deepEqual(await send(visit,{'x-grant':c.sign('invalid')}),[401,'']);
 assert.deepEqual(await send({...visit,name:random()}),[400,'']);
 assert.deepEqual(await send('x'.repeat(1025)),[413,'']);
 assert.deepEqual(await request(api.port,ca,'/report'),[405,'']);
 assert.equal((await management('/report',random())).status,401);
 assert.equal((await management('/revoke/'+id,viewer,'POST')).status,403);
 const label=(k,name)=>fetch('http://127.0.0.1:'+api.management+'/label/'+id,{method:'POST',headers:{authorization:'Bearer '+k,'X-Inventory-Name':name}});
 assert.equal((await label(viewer,'NODE-7')).status,403);
 assert.equal((await label(admin,'bad.name')).status,400);
 assert.equal((await label(admin,'NODE-7')).status,204);
 assert.equal((await report(admin)).keys[0].hostname,'NODE-7');
 assert.deepEqual((await report()).keys,[]);
 await api.close();api=undefined;api=await boot();
 assert.deepEqual(await send(visit),[204,'']);
 assert.equal((await report()).rows[0].n,1);
 const now=Date.now();
 for(let i=0;i<5;i++){
   const results=await Promise.all(Array.from({length:10},()=>send({...visit,id:crypto.randomUUID()})));
   assert(results.every(([s])=>s===204));
 }
 t.diagnostic('50 signed HTTPS writes in '+(Date.now()-now)+' ms, one synthetic key');
 assert.equal((await report()).rows[0].n,51);
 if(process.env.ENDPOINT_TEST==='1'){
   const caFile=path.join(temp,'root.pem');fs.writeFileSync(caFile,ca);
   const env={...process.env,OBS_LAB_CA:caFile,OBS_AUTHORITY:anchor,OBS_AUDIT:'https://127.0.0.1:'+api.port,
     OBS_ISSUER:'https://127.0.0.1:'+ra.address().port,OBS_VOUCHER:issuer.issue(authority,'endpoint')};
   await require('node:util').promisify(require('node:child_process').execFile)('dotnet',
     [path.join(__dirname,'../windows/bin/Release/net8.0/Endpoint.dll'),'--synthetic'],{env,windowsHide:true});
   assert((await report()).rows.some(r=>r.service==='cursor'&&r.kind==='running'&&r.n===1));
   assert((await report(admin)).keys.some(k=>k.hostname==='LAB-PC-017'));
   assert(!JSON.stringify(await report()).includes('LAB-PC-017'));
   assert(!JSON.stringify((await report(admin)).rows).includes('LAB-PC-017'));
   let calls=0;
   const hostile=https.createServer(tls.server,(req,res)=>{
     calls++;
     req.resume();
     res.writeHead(307,{Location:'/unexpected'}).end('{"command":"collect","interval":1}');
   });
   hostile.listen(0,'127.0.0.1');
   await require('node:events').once(hostile,'listening');
   try{
    await assert.rejects(require('node:util').promisify(require('node:child_process').execFile)('dotnet',
      [path.join(__dirname,'../windows/bin/Release/net8.0/Endpoint.dll'),'--synthetic'],
      {env:{...env,OBS_VOUCHER:issuer.issue(authority,'endpoint'),OBS_AUDIT:'https://127.0.0.1:'+hostile.address().port},windowsHide:true}));
    assert.equal(calls,1);
   }finally{hostile.close()}
   t.diagnostic('Native .NET client, synthetic input, independent registration and HTTPS');
 }
 if(process.env.CONSOLE_TEST==='1'){
   process.env.MANAGEMENT_URL='http://127.0.0.1:'+api.management;
   await require('./console.cjs')(viewer,admin);
 }
 assert.equal((await management('/revoke/'+id,admin,'POST')).status,204);
 const keys=(await report(admin)).keys;
 assert.equal(keys.find(k=>k.handle===id).revoked,true);
 assert(keys.filter(k=>k.handle!==id).every(k=>!k.revoked));
 assert.deepEqual(await send(visit),[403,'']);
 await api.close();api=undefined;api=await boot();
 assert.deepEqual(await send(visit),[403,'']);
 const rotated=client();
 const reg=JSON.parse((await register(rotated.proof(issuer.issue(authority,'local'))))[1]);
 const body=JSON.stringify({...visit,id:crypto.randomUUID()});
 const hdr={'x-public':rotated.spki,'x-key':reg.id,'x-grant':reg.grant,'x-signature':rotated.sign(body)};
 assert.deepEqual(await send(body,hdr),[204,'']);
 for(let i=1;i<180;i++) assert.equal((await send(body,hdr))[0],204);
 assert.equal((await send(body,hdr))[0],429);
 t.diagnostic('Restart persisted revocation, replacement key accepted, 181st request throttled');
 const file=(name,text)=>{const f=path.join(temp,name);fs.writeFileSync(f,text);return f};
 await require('node:util').promisify(require('node:child_process').execFile)(process.execPath,[
   path.join(__dirname,'guest.cjs'),'https://127.0.0.1:'+api.port,'https://127.0.0.1:'+ra.address().port,
   file('public',anchor),file('test.pem',ca),file('ticket',issuer.issue(authority,'endpoint'))
 ],{windowsHide:true});
 assert.equal((await report()).rows.find(r=>r.kind==='running').n,process.env.ENDPOINT_TEST==='1'?2:1);
 t.diagnostic('Guest script against local HTTPS with one increment for two deliveries');
});
test('retention expiry and blocked-key tombstones',async()=>{
 const db=new Store(undefined,'memory://');
 try{
  await db.migrate();
  const o={id:random(),uuid:crypto.randomUUID(),day:'2020-01-01',hash:random(),fields:['browser','chatgpt','visit','document','','','','observed']};
  await db.accept(o);await db.revoke(o.id);await db.retain(30);
  const r=await db.report('admin');
  assert.equal(r.rows.length,0);assert(r.keys[0].revoked);
  assert.equal((await db.tx(q=>q.query('SELECT * FROM receipts'))).rows.length,0);
  await assert.rejects(db.retain(1));
 }finally{await db.close()}
});
