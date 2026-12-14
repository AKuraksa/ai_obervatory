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
 assert(['prepare','prove','accept','enroll','test','deny','offline'].includes(mode));
 if(mode!=='prepare')assert(fs.existsSync(path.join(dir,'lab-owner')));
 if(mode==='prepare' && fs.existsSync(dir))assert.equal(fs.readFileSync(path.join(dir,'lab-owner'),'utf8'),cfg.id);
 const ctx=await chromium.launchPersistentContext(dir,{channel,headless:false,chromiumSandbox:true,
   ignoreDefaultArgs:['--disable-extensions'],args:['--profile-directory=Default']});
 try{
   const page=ctx.pages()[0]||await ctx.newPage();
   if(mode==='prepare'){
     fs.writeFileSync(path.join(dir,'lab-owner'),cfg.id);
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
   ctx.on('request',r=>{if(r.url()===origin+'/events'&&r.method()==='POST')posts++});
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
   await page.locator('button').click({timeout:5000});
   assert.equal(await page.locator('output').innerText(),'1');
   await pause(500);
   for(let i=0;i<240 && await sw.evaluate(()=>pending.size>0);i++)await pause(100);
   assert(await sw.evaluate(()=>pending.size===0));
   console.log({posts,acks});
   assert.deepEqual([posts,acks],mode==='deny'?[0,0]:mode==='offline'?[8,5]:[6,6]);
   console.log('PASS',mode);
 }finally{await ctx.close()}
}
process.exitCode=1;
main().then(()=>process.exitCode=0).catch(e=>console.error('Lab failure:',e.message.split('\n')[0]));
