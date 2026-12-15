// Fixture-only MV3 test. fetch is captured in the test copy. Node performs verified TLS.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),https=require('node:https');
const {chromium}=require(process.env.PW_MODULE||'playwright-core');
const issuer=require('../issuer.cjs'),{Store}=require('../dist/store'),{start}=require('../dist/main');
const assert=require('node:assert/strict');
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'obs-mv3-')),dir=path.join(temp,'issuer'),ext=path.join(temp,'sensor');
const random=()=>crypto.randomBytes(32).toString('hex');
const launch=()=>chromium.launchPersistentContext(path.join(temp,'profile'),{channel:'chromium',headless:true,chromiumSandbox:true,
 args:['--disable-extensions-except='+ext,'--load-extension='+ext,'--host-resolver-rules=MAP * ~NOTFOUND']});
async function run(){
 const anchor=issuer.init(dir),tls=require('../../tests/tls.cjs')(),viewer=random(),marker=random();
 const ra=issuer.listener(dir,tls.server);let api,ctx;
 try{
  ra.listen(0,'127.0.0.1');await require('node:events').once(ra,'listening');
  api=await start(new Store(undefined,'memory://'),anchor,random(),viewer,tls.server,0,0);
  const audit='https://127.0.0.1:'+api.port,enroll='https://127.0.0.1:'+ra.address().port;
  require('../package-sensor.cjs')(ext,audit,enroll,anchor,'local',issuer.issue(dir,'local'));
  const worker=path.join(ext,'worker.js');
  fs.writeFileSync(worker,`globalThis.errors=[];addEventListener('error',e=>errors.push(e.message));globalThis.sent=[];globalThis.waiting=[];
   globalThis.fetch=(url,options)=>new Promise(resolve=>{sent.push({url,options});waiting.push(resolve)});
  `+fs.readFileSync(worker,'utf8'));
  ctx=await launch();
  let sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:45000});
  const pause=ms=>new Promise(r=>setTimeout(r,ms));
  async function forward(index,registration){
   await sw.evaluate(async i=>{
    const until=Date.now()+90000;
    while(!sent[i]&&Date.now()<until)await new Promise(r=>setTimeout(r,100));
   },index);
   const item=await sw.evaluate(i=>{const s=sent[i];return s&&[s.url,s.options.body,s.options.headers,s.options.redirect,s.options.credentials]},index);
   if(!item)console.error(await sw.evaluate(()=>[typeof registering,typeof localTicket,typeof localAuthority,errors,chrome.runtime.onInstalled.hasListeners()]));assert(item,'Missing worker request '+index);
   const [url,body,headers,redirect,credentials]=item;
   assert.equal(url,registration?enroll+'/enroll':audit+'/events');
   assert.equal(redirect,'error');assert.equal(credentials,'omit');assert(!JSON.stringify(item).includes(marker));
   const reply=await new Promise((ok,no)=>{
     const req=https.request(url,{ca:tls.ca,method:'POST',headers},r=>{
       let data='';r.on('data',b=>data+=b);r.on('end',()=>ok({status:r.statusCode,data}));
     });req.on('error',no);req.end(body);
   });
   assert.equal(reply.status,registration?200:204);
   await sw.evaluate(({index,status,data})=>waiting[index](new Response(data||null,{status})),{index,...reply});
  }
  await forward(0,true);
  for(let n=0;n<60&&!await sw.evaluate(async()=>!!await identity());n++)await pause(70);
  assert(await sw.evaluate(async()=>!!await identity()));
  const page=ctx.pages()[0];
  await page.route('https://chatgpt.com/',r=>r.fulfill({contentType:'text/html',body:
    '<form><textarea id="prompt-textarea">'+marker+'</textarea><input type="file"><button type="button" data-testid="send-button">Send</button></form><article>'+marker+'</article>'}));
  await page.goto('https://chatgpt.com/');await page.bringToFront();
  for(let i=1;i<=7;i++)await forward(i,false);
  const file=path.join(temp,marker+'.txt');fs.writeFileSync(file,marker);
  await page.locator('input').setInputFiles(file);
  await page.locator('button').click();
  for(let i=8;i<=10;i++)await forward(i,false);
  const report=await (await fetch('http://127.0.0.1:'+api.management+'/report',{headers:{authorization:'Bearer '+viewer}})).json();
  assert.equal(report.rows.reduce((a,r)=>a+r.n,0),10);
  assert(!JSON.stringify(report).includes(marker));
  assert.deepEqual(report.rows.filter(r=>r.kind==='file').map(r=>r.source).sort(),['adapter_submit','picker']);
  await page.locator('button').click();
  for(let n=0;n<80&&!await sw.evaluate(()=>sent.length>=12);n++)await pause(50);
  const queued=await sw.evaluate(async()=>{await writes;return (await chrome.storage.local.get('outbox')).outbox.map(x=>x.event.id)});
  assert.equal(queued.length,1);
  await ctx.close();ctx=await launch();
  const next=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:45000});
  assert(await next.evaluate(async()=>!!await identity()));
  for(let n=0;n<1450&&!await next.evaluate(()=>sent.length>=1);n++)await pause(50);
  assert.deepEqual((await next.evaluate(()=>sent.map(x=>JSON.parse(x.options.body).id))).sort(),queued.sort());
  sw=next;
  await forward(0,false);
  for(let n=0;n<100&&!await sw.evaluate(async()=>!(await chrome.storage.local.get('outbox')).outbox.length);n++)await pause(100);
  assert.equal(await sw.evaluate(async()=>{await writes;return (await chrome.storage.local.get('outbox')).outbox.length}),0);
  await forward(0,false);
  const finalReport=await (await fetch('http://127.0.0.1:'+api.management+'/report',{headers:{authorization:'Bearer '+viewer}})).json();
  assert.equal(finalReport.rows.reduce((a,r)=>a+r.n,0),11);
  assert.equal(finalReport.rows.filter(r=>r.kind==='file').reduce((a,r)=>a+r.n,0),2);
  assert(!await sw.evaluate(async m=>JSON.stringify(await chrome.storage.local.get()).includes(m),marker));
  await sw.evaluate(async()=>chrome.storage.local.set({disabled:true}));
  assert(!await sw.evaluate(async()=>!!await identity()));
  console.log('PASS restart, preserved UUID, acknowledgement, replay, local withdrawal');
  console.log('PASS MV3 signing, independent enrollment, 11 accepted events via Node HTTPS replay, restart. Browser transport substituted.');
 }finally{await ctx?.close();ra.close();await api?.close();fs.rmSync(temp,{recursive:true,force:true})}
}
run().then(()=>process.exit(0)).catch(e=>{console.error(e.message.slice(0,200));process.exit(1)});
