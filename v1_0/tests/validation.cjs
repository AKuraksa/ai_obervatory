const {test,after}=require('node:test');
const assert=require('node:assert/strict');
const https=require('node:https'),vm=require('node:vm'),fs=require('node:fs');
const {randomUUID,randomBytes,KeyObject,timingSafeEqual}=require('node:crypto');
const {once}=require('node:events');
const cert=require('./tls.cjs')();
require('node:tls').setDefaultCACertificates([cert.ca.toString()]);
const audit=require('../audit.cjs');
const listen=async s=>{s.listen(0,'127.0.0.1');await once(s,'listening');return 'https://127.0.0.1:'+s.address().port+'/events'};
const make=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
const event=()=>({v:1,sensor:1,registry:1,id:randomUUID(),day:new Date().toISOString().slice(0,10),
  service:'claude',kind:'visit',source:'document',confidence:'observed'});
const headers={'Content-Type':'application/json'};
const marker=randomUUID();
function harness(key,send,fast=true){
  let change;
  const sandbox=vm.createContext({chrome:{storage:{onChanged:{addListener:fn=>change=fn}}},
    identity:async()=>({id:'lab',key}),crypto,AbortController,AbortSignal,btoa,TextEncoder,
    setTimeout:fast ? fn=>setImmediate(fn):setTimeout,fetch:send});
  vm.runInContext(fs.readFileSync('sensor/transport.js','utf8'),sandbox);
  return {send:sandbox.deliver,context:sandbox,revoke:()=>change({},'managed')};
}
let pair,keys,endpoint,counts,server;
test('setup signed lab',async()=>{
  pair=await make();keys=new Map([['lab',KeyObject.from(pair.publicKey)]]);
  ({server,counts}=audit(cert.server,keys));
  endpoint=await listen(server);
});
after(()=>server?.close());
async function post(data,key=pair.privateKey,id='lab'){
 const body=JSON.stringify(data);
 const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,Buffer.from(body));
 const r=await fetch(endpoint,{method:'POST',headers:{...headers,'X-Key':id,'X-Signature':Buffer.from(sig).toString('base64')},body});
 assert.equal(await r.text(),'');return r.status;
}
for(const [name,code] of [['wrong','ERR_TLS_CERT_ALTNAME_INVALID'],['expired','CERT_HAS_EXPIRED']]){
 test('Node rejects '+name,async()=>{
  const s=https.createServer(cert[name]);const url=await listen(s);
  try {await assert.rejects(fetch(url),e=>e.cause?.code===code)}finally{s.close()}
 });
}
test('missing signature',async()=>{
 const r=await fetch(endpoint,{method:'POST',headers,body:JSON.stringify(event())});assert.equal(r.status,401);
});
test('independent CA rejected by Node',async()=>{
 const other=require('./tls.cjs')();
 const s=https.createServer({...other.server,cert:Buffer.concat([other.server.cert,other.ca])});
 const url=await listen(s);
 try {await assert.rejects(fetch(url),e=>['SELF_SIGNED_CERT_IN_CHAIN','UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY','CERT_SIGNATURE_FAILURE'].includes(e.cause?.code))}
 finally{s.close()}
});
test('transport exception and private input never enter diagnostics or queue payload',async()=>{
 const diagnostics=[],bodies=[];
 const h=harness(pair.privateKey,(_,o)=>{bodies.push([o.body,o.headers]);throw Error(marker)});
 h.context.console={log:x=>diagnostics.push(x),error:x=>diagnostics.push(x),warn:x=>diagnostics.push(x)};
 await h.send(event());
 assert.equal(bodies.length,3);
 assert(!JSON.stringify([bodies,diagnostics]).includes(marker));
 assert.equal(vm.runInContext('pending.size',h.context),0);
});
test('unknown identity',async()=>assert.equal(await post(event(),pair.privateKey,'fake'),401));
test('forged signature',async()=>assert.equal(await post(event(),(await make()).privateKey),401));
test('replay and conflicting ID',async()=>{
 const e=event();assert.deepEqual(await Promise.all([post(e),post(e)]),[204,204]);
 assert.equal([...counts.values()][0],1);assert.equal(await post({...e,service:'gemini'}),409);
});
test('revocation and rotation',async()=>{
 const next=await make();keys.delete('lab');assert.equal(await post(event()),401);
 keys.set('new',KeyObject.from(next.publicKey));
 assert.equal(await post(event(),next.privateKey,'new'),204);
 keys.set('lab',KeyObject.from(pair.publicKey));
});
for(const [name,patch] of Object.entries({future:{day:'2100-01-01'},old:{day:'2000-01-01'},
  type:{kind:'command'},private:{prompt:marker},forbidden:{url:marker},oversize:{value:marker.repeat(30)}})){
 test('reject '+name,async()=>{
   assert.equal(await post({...event(),...patch}),name==='oversize'?413:400);
   assert(!JSON.stringify([...counts]).includes(marker));
 });
}
test('bounded local burst',async()=>{
 const a=audit(cert.server,keys,4),url=await listen(a.server);
 try {
 const codes=await Promise.all(Array.from({length:12},async()=> (await fetch(url)).status));
 assert.equal(codes.filter(x=>x===429).length,8);
 }finally{a.server.close()}
});
test('bearer replay before and after revoke',async()=>{
 let token=randomBytes(32);
 const s=https.createServer(cert.server,(req,res)=>{
   const b=Buffer.from(req.headers.authorization||'','base64');
   res.writeHead(b.length===token.length && timingSafeEqual(b,token)?204:401);res.end();
 });
 const url=await listen(s),auth=token.toString('base64');
 const send=async()=> (await fetch(url,{method:'POST',headers:{Authorization:auth}})).status;
 try{assert.equal(await send(),204);assert.equal(await send(),204);token=randomBytes(32);assert.equal(await send(),401)}
 finally{s.close()}
});
for(const [name,payload] of Object.entries({script:'globalThis.compromised=true',config:'{"monitor":"*"}',
 command:'{"command":"stop"}',mime:'unexpected',large:'x'.repeat(2**20),invalid:'',slow:'',errors:''})){
 test('hostile '+name,async()=>{
   let attempts=0,reads=0;
   const s=https.createServer(cert.server,(req,res)=>{
     attempts++;
     if(name==='invalid') return req.socket.end('invalid response');
     if(name==='slow') return;
     res.writeHead(name==='errors'?503:200,{'Content-Type':name==='mime'?'application/octet-stream':'application/javascript'});
     res.end(payload);
   });
   const url=await listen(s);
   const h=harness(pair.privateKey,async(_,options)=>{
     const response=await fetch(url,options);
     for(const method of ['json','text','arrayBuffer','blob'])response[method]=()=>{reads++;throw Error()};
     return response;
   });
   try {
     const started=Date.now();
     for(let i=0;i<(name==='errors'?4:1);i++)await h.send(event());
     if(name==='slow')assert(Date.now()-started>=14500);
     assert.equal(attempts,['slow','invalid'].includes(name)?3:name==='errors'?4:1);
     assert.equal(reads,0);assert.equal(h.context.compromised,undefined);
   }finally{s.closeAllConnections();s.close()}
 });
}
test('offline retry same body then successful delivery',async()=>{
 const sent=[];
 const h=harness(pair.privateKey,(_,o)=>{sent.push(o.body);if(sent.length<3)throw Error();return fetch(endpoint,o)});
 await h.send(event());assert.equal(sent.length,3);assert.equal(new Set(sent).size,1);
});
test('queue cap and cancel on policy change',async()=>{
 let attempts=0;
 const h=harness(pair.privateKey,(_,o)=>new Promise((resolve,reject)=>{
    attempts++;o.signal.addEventListener('abort',()=>reject(Error()));
 }));
 const jobs=Array.from({length:40},()=>h.send(event()));
 await new Promise(resolve=>setTimeout(resolve,200));
 assert.equal(attempts,16);h.revoke();await Promise.all(jobs);assert.equal(attempts,16);
});
test('anonymous sensor counters are opt-in and separate two signing keys',async()=>{
 const pairA=await make(),pairB=await make();
 const members=new Map([['a',KeyObject.from(pairA.publicKey)],['b',KeyObject.from(pairB.publicKey)]]);
 for(const enabled of [false,true]){
   const a=audit(cert.server,members,200,enabled),url=await listen(a.server);
   try {
     for(const id of ['a','b','a']){
       const body=JSON.stringify(event());
       const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},
         (id==='a'?pairA:pairB).privateKey,Buffer.from(body));
       const r=await fetch(url,{method:'POST',headers:{...headers,'X-Key':id,
         'X-Signature':Buffer.from(sig).toString('base64')},body});
       assert.equal(r.status,204);
     }
     assert.deepEqual([...a.counts.values()],[3]);
     assert.equal(a.sensors.size,enabled?2:0);
     if(enabled){
       assert.deepEqual([...a.sensors.get('a').values()],[2]);
       assert.deepEqual([...a.sensors.get('b').values()],[1]);
     }
   } finally {a.server.close()}
 }
});
