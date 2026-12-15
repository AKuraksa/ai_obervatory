// Windows or Linux guest. Explicit synthetic input. No inventory or browser activity.
const fs=require('node:fs'),crypto=require('node:crypto'),https=require('node:https'),assert=require('node:assert/strict');
const {digest,key,verify}=require('../protocol.cjs');
const [audit,issuer,anchorFile,caFile,ticketFile]=process.argv.slice(2);
for(const value of [audit,issuer]){
  const u=new URL(value);assert.equal(u.origin,value);assert.equal(u.protocol,'https:');
 if(u.hostname!=='127.0.0.1')require('../../deployment/lab/endpoint.cjs')(u.hostname);
}
assert.notEqual(audit,issuer);
const ca=fs.readFileSync(caFile),anchor=key(fs.readFileSync(anchorFile,'utf8').trim());
const token=fs.readFileSync(ticketFile,'utf8').trim();assert(/^[a-f0-9]{64}$/.test(token));
const pair=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const pub=pair.publicKey.export({format:'der',type:'spki'}),spki=pub.toString('base64'),id=digest(pub);
const sign=s=>crypto.sign('sha256',Buffer.from(s),{key:pair.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
function send(url,body,expected,h={}){
 return new Promise((ok,no)=>{
  const req=https.request(url,{ca,method:body?'POST':'GET',headers:{'Content-Type':'application/json',...h}},r=>{
   if(r.statusCode!==expected){r.destroy();return no(Error('Unexpected HTTP '+r.statusCode))}
   if(url===issuer+'/enroll'){
     let data='';r.on('data',b=>{data+=b;if(data.length>512)r.destroy()});
     r.on('end',()=>ok(data));r.on('error',no);
   }else{r.destroy();ok()}
  });req.on('error',no);req.setTimeout(8000,()=>req.destroy(Error('timeout')));req.end(body);
 });
}
async function run(){
 await send(audit+'/ready',null,204);
 await send(audit+'/events',null,405);
 await send(audit+'/events','{}',400);
 const {grant}=JSON.parse(await send(issuer+'/enroll',JSON.stringify({token,spki,proof:sign('obs-proof-v1|'+token)}),200));
 assert(verify(anchor,'obs-enroll-v1|endpoint|'+id,grant));
 const body=JSON.stringify({v:2,id:crypto.randomUUID(),day:new Date().toISOString().slice(0,10),sensor:1,registry:1,kind:'running',service:'cursor',source:'cim',confidence:'inferred'});
 const h={'X-Public':spki,'X-Grant':grant,'X-Scope':'endpoint','X-Key':id,'X-Signature':sign(body)};
 await send(audit+'/events',body,401,{...h,'X-Signature':grant});
 await send(audit+'/events',body,204,h);await send(audit+'/events',body,204,h);
 console.log('PASS synthetic guest transport. Expected Applications delta +1. Verify independently.');
}
run().catch(()=>{console.error('Guest verification failed');process.exitCode=1});
