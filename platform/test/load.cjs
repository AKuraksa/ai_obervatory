// Synthetic burst over verified HTTPS. No inventory or real service calls.
const crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),https=require('node:https');
const {start}=require('../dist/main'),{Store}=require('../dist/store'),issuer=require('../issuer.cjs'),assert=require('node:assert/strict');
const rand=()=>crypto.randomBytes(32).toString('hex');
async function run(){
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'obs-load-')),dir=path.join(tmp,'authority'),anchor=issuer.init(dir);
 const tls=require('../../tests/tls.cjs')(),viewer=rand();
 const db=new Store(process.env.EMPTY_TEST_DATABASE_URL,'memory://');
 const api=await start(db,anchor,rand(),viewer,tls.server,0,0);
 const agent=new https.Agent({keepAlive:true,ca:tls.ca,maxSockets:24});
 let duplicates=0,rejected=0,index=0,lat=[],accepted=0;
 const bytes=async()=>Number((await db.tx(q=>q.query("select sum(pg_total_relation_size(oid)) as bytes from pg_class where relname in ('daily','receipts','sensors')"))).rows[0].bytes);
 const initial=await bytes(),cpu=process.cpuUsage(),t=Date.now();
 try{
 async function runner(){
  while(index<500){
   const i=index++,pair=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
   const spki=pair.publicKey.export({format:'der',type:'spki'}).toString('base64');
   const sign=data=>crypto.sign('sha256',Buffer.from(data),{key:pair.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
   const scope=['fleet','endpoint','linux','network','fleet'][i%5];const token=issuer.issue(dir,scope);
   const {grant,id}=issuer.redeem(dir,{token,spki,proof:sign('obs-proof-v1|'+token)});
   const signals=[{kind:'visit',source:'document',confidence:'observed'},...['camera','microphone','notifications','geolocation'].map(capability=>({kind:'permission',source:'browser_query',confidence:'observed',capability,state:'prompt'}))];
   if(i%3)signals.push({kind:'interaction',source:'send_click',confidence:'inferred'});
   if(i%10===0)signals.push({kind:'file',source:'picker',confidence:'observed',state:'selected',outcome:'unknown',type:'document',size:'small'});
   if(scope!=='fleet')signals.splice(0,signals.length,scope==='linux'?{kind:'installed',service:'codex',source:'npm',confidence:'observed'}:scope==='network'?{kind:'network',service:'claude',source:'dns',confidence:'observed'}:{kind:'running',service:'cursor',source:'cim',confidence:'inferred'});
   for(const signal of signals){
    let body=JSON.stringify({...signal,v:scope==="fleet"?1:scope==="endpoint"?2:3,sensor:1,registry:["fleet","endpoint"].includes(scope)?1:2,id:crypto.randomUUID(),day:new Date().toISOString().slice(0,10),service:signal.service||['chatgpt','claude','gemini','copilot'][i%4]});
    const replay=i%10===0&&signal===signals[0];
    if(replay){
     const f=path.join(tmp,i+'.queue');
     fs.writeFileSync(f,body);await new Promise(r=>setTimeout(r,50));body=fs.readFileSync(f,'utf8');
    }
    for(let copy=0;copy<=(replay?1:0);copy++){
    const before=Date.now();
    await new Promise((ok,no)=>{
      const r=https.request({hostname:'127.0.0.1',port:api.port,agent,path:'/events',method:'POST',headers:{'Content-Type':'application/json','X-Key':id,'X-Grant':grant,'X-Scope':scope,'X-Public':spki,'X-Signature':sign(body)}},res=>{res.resume();if(res.statusCode===204)ok();else{rejected++;no(Error('status '+res.statusCode))}});
      r.on('error',no);r.end(body);
    });
    lat.push(Date.now()-before);if(copy)duplicates++;else accepted++;
    }
   }
  }
 }
 await Promise.all(Array.from({length:16},runner));
 const elapsed=Date.now()-t;
 const r=await (await fetch('http://127.0.0.1:'+api.management+'/report',{headers:{authorization:'Bearer '+viewer}})).json();
 assert.equal(r.totals.active,500);assert.equal(r.rows.reduce((a,b)=>a+b.n,0),accepted);
 lat.sort((a,b)=>a-b);assert.equal(duplicates,50);assert.equal(accepted,1483);assert.equal(rejected,0);
 console.log("OBS_LOAD "+JSON.stringify({keys:500,accepted,duplicates,rejected,elapsed,eps:accepted*1000/elapsed,latency:[.5,.95,.99].map(p=>lat[Math.floor(lat.length*p)]),cpu:process.cpuUsage(cpu),rss:process.memoryUsage().rss,growth:await bytes()-initial}));
 }finally{agent.destroy();await api.close();fs.rmSync(tmp,{recursive:true,force:true})}
}
run().catch(e=>{process.exitCode=1;console.error('Load test failed',e.code||e.name,/^status [0-9]+$/.test(e.message)?e.message:'')});
