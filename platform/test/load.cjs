// Synthetic burst over verified HTTPS. No inventory or real service calls.
const crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),https=require('node:https');
const {start}=require('../dist/main'),{Store}=require('../dist/store'),issuer=require('../issuer.cjs'),assert=require('node:assert/strict');
const rand=()=>crypto.randomBytes(32).toString('hex');
async function run(){
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'obs-load-')),dir=path.join(tmp,'authority'),anchor=issuer.init(dir);
 const tls=require('../../tests/tls.cjs')(),viewer=rand();
 const api=await start(new Store(process.env.EMPTY_TEST_DATABASE_URL,'memory://'),anchor,rand(),viewer,tls.server,0,0);
 const agent=new https.Agent({keepAlive:true,ca:tls.ca,maxSockets:24});
 let index=0,lat=[],accepted=0;
 const t=Date.now();
 try{
 async function runner(){
  while(index<500){
   const i=index++,pair=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
   const spki=pair.publicKey.export({format:'der',type:'spki'}).toString('base64');
   const sign=data=>crypto.sign('sha256',Buffer.from(data),{key:pair.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
   const token=issuer.issue(dir,'fleet');
   const {grant,id}=issuer.redeem(dir,{token,spki,proof:sign('obs-proof-v1|'+token)});
   const signals=[{kind:'visit',source:'document',confidence:'observed'},...['camera','microphone','notifications','geolocation'].map(capability=>({kind:'permission',source:'browser_query',confidence:'observed',capability,state:'prompt'}))];
   if(i%3)signals.push({kind:'interaction',source:'send_click',confidence:'inferred'});
   if(i%10===0)signals.push({kind:'file',source:'picker',confidence:'observed',state:'selected',outcome:'unknown',type:'document',size:'small'});
   for(const signal of signals){
    const body=JSON.stringify({...signal,v:1,sensor:1,registry:1,id:crypto.randomUUID(),day:new Date().toISOString().slice(0,10),service:['chatgpt','claude','gemini','copilot'][i%4]});
    const before=Date.now();
    await new Promise((ok,no)=>{
      const r=https.request({hostname:'127.0.0.1',port:api.port,agent,path:'/events',method:'POST',headers:{'Content-Type':'application/json','X-Key':id,'X-Grant':grant,'X-Scope':'fleet','X-Public':spki,'X-Signature':sign(body)}},res=>{res.resume();res.statusCode===204?ok():no(Error('status '+res.statusCode))});
      r.on('error',no);r.end(body);
    });
    lat.push(Date.now()-before);accepted++;
   }
  }
 }
 await Promise.all(Array.from({length:16},runner));
 const elapsed=Date.now()-t;
 const r=await (await fetch('http://127.0.0.1:'+api.management+'/report',{headers:{authorization:'Bearer '+viewer}})).json();
 assert.equal(r.totals.active,500);assert.equal(r.rows.reduce((a,b)=>a+b.n,0),accepted);
 lat.sort((a,b)=>a-b);console.log({keys:500,accepted,elapsed,p95:lat[Math.floor(lat.length*.95)]});
 }finally{agent.destroy();await api.close();fs.rmSync(tmp,{recursive:true,force:true})}
}
run().catch(()=>{process.exitCode=1;console.error('Load test failed')});
