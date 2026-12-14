const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {setTimeout:pause}=require('node:timers/promises');
const {chromium}=require(process.env.PW_MODULE||'playwright-core');
const cfg=require('./deployment.json');
const [mode,channel,slot,location,expected]=process.argv.slice(2);
assert(['chrome','msedge'].includes(channel)&&/^(?:[1-9]|1[0-6])$/.test(slot));
assert(/^[a-p]{32}$/.test(cfg.id));
require('./endpoint.cjs')(cfg.host);
const dir=path.join(process.env.LOCALAPPDATA,'ObservatoryLab-'+cfg.id,channel+'-'+slot);
const file=kind=>path.resolve(location,slot+'-'+kind+'.json');
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'));
async function main(){
 require('./profile.cjs')(dir,cfg.id,mode==='prepare');
 if(mode==='trust'){
   const {X509Certificate,createHash}=require('node:crypto');
   const ca=new X509Certificate(fs.readFileSync(location));
   assert(ca.ca && ca.subject==='CN=Disposable-front-CA' && ca.verify(ca.publicKey));
   assert.equal(ca.fingerprint256.replaceAll(':',''),expected.replaceAll(':','').toUpperCase());
   const dbfile=path.join(dir,'Default','ServerCertificate');
   assert(fs.existsSync(dbfile),'No profile-only Chrome certificate database. Stop here.');
   const db=new (require('node:sqlite').DatabaseSync)(dbfile);
   try {
     db.prepare('INSERT INTO certificates(sha256hash_hex,der_cert,trust_settings) VALUES(?,?,?)')
       .run(createHash('sha256').update(ca.raw).digest('hex'),ca.raw,Buffer.from([10,2,8,3]));
   } finally {db.close()}
   console.log('Temporary profile CA installed. Never use this profile outside the isolated lab.');
   return;
 }
 assert(['prepare','prove','accept','enroll','test','deny','offline','files','malformed'].includes(mode));
 if(mode==='malformed'){
   const https=require('node:https'),ca=fs.readFileSync(location);
   const probe=(method,route,status)=>new Promise((resolve,reject)=>{
     const req=https.request({hostname:cfg.host,path:route,method,ca,rejectUnauthorized:true,
       headers:method==='POST'?{'Content-Type':'application/json'}:{}},res=>{
       res.resume();
       res.on('error',reject);
       res.on('end',()=>res.statusCode===status?resolve():reject(Error('Unexpected HTTP status '+res.statusCode)));
     });
     req.on('error',reject);
     req.setTimeout(5000,()=>req.destroy(Error('Probe timeout')));
     req.end(method==='POST'?'{}':undefined);
   });
   await probe('GET','/health',200);
   await probe('POST','/events',400);
   await probe('GET','/events',405);
   console.log('PASS HTTP 200 / 400 / 405. Verify zero aggregate delta on VM1.');
   return;
 }
 const ctx=await chromium.launchPersistentContext(dir,{channel,headless:false,chromiumSandbox:true,
   ignoreDefaultArgs:['--disable-extensions'],args:['--profile-directory=Default']});
 try{
   const page=ctx.pages()[0]||await ctx.newPage();
   if(mode==='prepare'){
     await page.goto((channel==='chrome'?'chrome':'edge')+'://certificate-manager/localcerts').catch(()=>{});
     await pause(500);
     await page.goto(channel==='chrome'?'chrome://extensions/':'edge://extensions/');
     console.log('Load the unpacked sensor and verify policy. Press Enter in this console to close.');
     await new Promise(resolve=>process.stdin.once('data',resolve));process.stdin.pause();
     return;
   }
   const url='chrome-extension://'+cfg.id+'/';
   await page.goto(url+'station.html');
   assert.equal(await page.evaluate(()=>chrome.runtime.id),cfg.id);
   const find=()=>ctx.serviceWorkers().find(w=>w.url()===url+'worker.js');
   const waiting=find()||ctx.waitForEvent('serviceworker',{predicate:w=>w.url()===url+'worker.js',timeout:15000});
   await page.evaluate(()=>chrome.runtime.sendMessage({authorize:true}).catch(()=>{}));
   const sw=await waiting;
   const authorized=()=>sw.evaluate(async()=>Boolean(await identity()));
   if(['enroll','prove','accept'].includes(mode)){
     assert.deepEqual(await sw.evaluate(()=>chrome.storage.managed.get()),cfg.policy,'Real managed policy not effective');
     const channelAdapter=require('./enroll.cjs')(sw);
     if(mode!=='accept'){
       const job=read(file('challenge'));assert.equal(job.id,cfg.id);
       assert(/^[a-zA-Z0-9+/]{43}=$/.test(job.challenge));
       const proof=await channelAdapter.prove(job.challenge);
       fs.writeFileSync(file('proof')+'.part',JSON.stringify(proof),{flag:'wx'});
       assert(!fs.existsSync(file('proof')));
       fs.renameSync(file('proof')+'.part',file('proof'));
       console.log('Proof ready.');
       if(mode==='prove')return;
     }
     for(let i=0;i<1200&&!fs.existsSync(file('grant'));i++){
       if(i%10===0)await page.evaluate(()=>chrome.runtime.sendMessage({authorize:true}).catch(()=>{}));
       await pause(1000);
     }
     const grant=read(file('grant'));
     assert.equal(grant.scope,'fleet');
     await channelAdapter.install(grant);assert(await authorized());
     console.log('PASS signed grant and managed authorization');return;
   }
   assert.equal(await authorized(),mode!=='deny');
   const origin='https://'+cfg.host;
   let posts=0,acks=0;
   const canary=require('node:crypto').randomUUID(),events=[];
   let unsafe=false;
   ctx.on('request',r=>{
     if(r.url()!==origin+'/events'||r.method()!=='POST')return;
     posts++;
     if(mode==='files'){
       const body=r.postData()||'';
       try{
         const event=JSON.parse(body);
         if(body.includes(canary)||!require('./sensor/contract.js')(event,['chatgpt']))unsafe=true;
         else events.push(event);
       }catch{unsafe=true}
     }
   });
   ctx.on('response',r=>{if(r.url()===origin+'/events'&&r.status()===204)acks++});
   ctx.on('requestfailed',r=>{if(r.url()===origin+'/events')console.log(r.failure()?.errorText.match(/ERR_[A-Z_]+/)?.[0]||'transport error')});
   const response=await page.goto(origin+'/fixture/');
   assert.equal(response.status(),200);
   assert.equal(page.url(),origin+'/fixture/');
   await page.bringToFront();
   for(let i=0;i<80 && acks<5 && mode!=='deny';i++)await pause(100);
   if(mode==='deny')await pause(2000);
   if(mode==='offline'){
     console.log('Stop Nginx after the initial five acknowledgments, then press Enter.');
     await new Promise(resolve=>process.stdin.once('data',resolve));process.stdin.pause();
     assert.equal(acks,5);
   }
   if(mode==='files'){
     assert.equal(acks,5);
     const picker=path.join(require('node:os').tmpdir(),canary+'-a.txt');
     fs.writeFileSync(picker,'content-a-'+canary,{flag:'wx'});
     try{
       await page.locator('#file').setInputFiles(picker);
       for(let i=0;i<80 && acks<6;i++)await pause(100);
       assert.equal(acks,6);
     }finally{fs.unlinkSync(picker)}
   }
   await page.locator('button').click({timeout:5000});
   if(mode==='files'){
     const file=path.join(require('node:os').tmpdir(),canary+'-b.txt');
     fs.writeFileSync(file,'content-b-'+canary,{flag:'wx'});
     try{
       const box=await page.locator('button').boundingBox();
       const session=await ctx.newCDPSession(page);
       for(const type of ['dragEnter','dragOver','drop'])
         await session.send('Input.dispatchDragEvent',{type,x:box.x+5,y:box.y+5,data:{items:[],files:[file],dragOperationsMask:1}});
       for(let i=0;i<100 && acks<9;i++)await pause(100);
     }finally{fs.unlinkSync(file)}
     assert(!unsafe,'Canary or invalid event in request');
     assert.deepEqual(events.map(e=>e.source).filter(s=>['picker','drop','adapter_submit'].includes(s)).sort(),['adapter_submit','drop','picker']);
     assert.deepEqual(events.map(e=>e.kind).sort(),['file','file','file','interaction','permission','permission','permission','permission','visit']);
     assert(events.filter(e=>e.kind==='file').every(e=>e.outcome==='unknown'));
   }
   assert.equal(await page.locator('output').innerText(),'1');
   await pause(500);
   for(let i=0;i<240 && await sw.evaluate(()=>pending.size>0);i++)await pause(100);
   assert(await sw.evaluate(()=>pending.size===0));
   console.log({posts,acks});
   assert.deepEqual([posts,acks],mode==='deny'?[0,0]:mode==='offline'?[8,5]:mode==='files'?[9,9]:[6,6]);
   console.log('PASS',mode);
 }finally{await ctx.close()}
}
process.exitCode=1;
main().then(()=>process.exitCode=0).catch(e=>console.error('Lab failure:',e.message.split('\n')[0]));
