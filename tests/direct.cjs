const offlineChannel=require('./enroll.cjs');
const {chromium}=require(process.env.PW_MODULE || 'playwright-core');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {DatabaseSync}=require('node:sqlite');
const {X509Certificate,createHash}=require('node:crypto');
const assert=require('node:assert/strict');
const {once}=require('node:events');
const audit=require('../audit.cjs');
const certs=require('./tls.cjs')();
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'obs-direct-'));
const issuer=require('../provision.cjs')();
const ext=issuer.assemble(dir);
const launch=()=>chromium.launchPersistentContext(dir,{channel:'chromium',headless:true,chromiumSandbox:true,
  args:['--disable-extensions-except='+ext,'--load-extension='+ext,'--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
// Independent certificate control on exactly the same listener. A GET can never ingest an event.
function nodeProbe(){
  return new Promise(resolve=>{
    const request=require('node:https').get('https://127.0.0.1:9443/',{ca:certs.ca,agent:false},response=>{
      response.resume();
      resolve(response.statusCode);
    });
    request.setTimeout(5000,()=>request.destroy());
    request.on('error',err=>resolve(err.code || 'failed'));
  });
}
async function run(){
 const ctx=await launch();
 try {
   const sw=ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker',{timeout:10000});
   assert.equal(await sw.evaluate(async()=>Boolean(await identity())),false);
   await issuer.provision(offlineChannel(sw),'local');
   await ctx.pages()[0].goto('chrome://certificate-manager/localcerts');
   await ctx.pages()[0].waitForTimeout(800);
 } finally {await ctx.close()}
 const profile=path.join(dir,'Default');
 const db=new DatabaseSync(path.join(profile,'ServerCertificate'));
 const der=new X509Certificate(certs.ca).raw;
 // Chromium CertificateMetadata.trust.trust_type = TRUSTED, only in this throwaway directory.
 db.prepare('INSERT INTO certificates(sha256hash_hex,der_cert,trust_settings) VALUES(?,?,?)')
   .run(createHash('sha256').update(der).digest('hex'),der,Buffer.from([10,2,8,3]));
 db.close();
 const inventory=audit.loadInventory(issuer.trust(),issuer.snapshot());
 let passed=0,controls=0;
 const cases=['server','wrong','expired','offline','timeout','server'];
 for(const name of cases){
   const {server,counts}=audit(certs[name] || certs.server,inventory);
   const sockets=new Set();
   // A silent TCP listener for timeout testing never reads the TLS client data.
   const listener=name==='timeout'?require('node:net').createServer(socket=>{
     sockets.add(socket);socket.on('error',()=>{});socket.once('close',()=>sockets.delete(socket));
   }):server;
   listener.listen(9443,'127.0.0.1');await once(listener,'listening');
   if(name==='offline') {listener.close();await once(listener,'close')}
   const control=certs[name]?await nodeProbe():'omitted';
   if(certs[name] && control===({server:400,wrong:'ERR_TLS_CERT_ALTNAME_INVALID',expired:'CERT_HAS_EXPIRED'})[name])controls++;
   const browser=await launch();
   try {
     const sw=browser.serviceWorkers()[0] || await browser.waitForEvent('serviceworker',{timeout:10000});
     const approved=await sw.evaluate(async()=>Boolean(await identity()));
     const page=browser.pages()[0];
     let result='omitted';
     if(certs[name]){
       try {result=(await page.goto('https://127.0.0.1:9443/',{timeout:8000})).status()}
       catch(err){result=err.message.match(/ERR_[A-Z_]+/)?.[0] || 'failed'}
     }
     let attempts=0,acks=0;
     const failures={};
     const isAudit=req=>req.url()==='https://127.0.0.1:9443/events' && req.method()==='POST';
     browser.on('request',req=>{if(isAudit(req)) attempts++});
     browser.on('response',res=>{if(isAudit(res.request()) && res.status()===204) acks++});
     browser.on('requestfailed',req=>{
       if(!isAudit(req)) return;
       const reason=req.failure()?.errorText.match(/ERR_[A-Z_]+/)?.[0] || 'other';
       failures[reason]=(failures[reason]||0)+1;
     });
     await page.route('https://chatgpt.com/',r=>r.fulfill({contentType:'text/html',body:
       '<form><textarea id="prompt-textarea"></textarea><button type="button" data-testid="send-button">Send</button></form><script>window.n=0;document.onclick=()=>n++</script>'}));
     await page.goto('https://chatgpt.com/');
     await page.bringToFront();
     const ready=Date.now()+6000;
     while(approved && attempts<5 && Date.now()<ready) await page.waitForTimeout(80);
     await page.locator('button').click({timeout:5000});
     assert.equal(await page.evaluate(()=>n),1);
     const deadline=Date.now()+24000;
     while(Date.now()<deadline){
       await page.waitForTimeout(200);
       if(attempts>=6 && await sw.evaluate(()=>pending.size===0))break;
     }
     const drained=await sw.evaluate(()=>pending.size===0);
     const accepted=[...counts.values()].reduce((a,b)=>a+b,0);
     console.log(name,{approved,control,probe:result,attempts,acks,failures,accepted,drained});
     if(!approved) assert.equal(counts.size,0);
     const expected={server:400,wrong:'ERR_CERT_COMMON_NAME_INVALID',expired:'ERR_CERT_DATE_INVALID'};
     if(!approved || !drained)continue;
     if(name==='server'){
       if(result===400 && accepted===6 && counts.size===6 && acks===6)passed++;
     } else if(acks===0 && accepted===0 && attempts===18) {
       if(name==='offline' && failures.ERR_CONNECTION_REFUSED===18)passed++;
       if(name==='timeout' && Date.now()-deadline+24000>=14000 && Object.values(failures).reduce((a,b)=>a+b,0)===18)passed++;
       if(expected[name] && result===expected[name] && failures[expected[name]]===18)passed++;
     }
   } finally {
     await browser.close();
     for(const socket of sockets) socket.destroy();
     if(listener.listening){listener.close();await once(listener,'close')}
   }
 }
 console.log({nodeControls:controls,browserCases:passed});
 assert.equal(controls,4,'TLS controls incomplete');
 assert.equal(passed,cases.length,'Direct transport gate incomplete');
}
process.exitCode=1;
run().then(()=>process.exitCode=0).catch(console.error).finally(()=>fs.rmSync(dir,{recursive:true,force:true}));
