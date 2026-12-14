const offlineChannel=require('./enroll.cjs');
const {chromium} = require(process.env.PW_MODULE || 'playwright-core');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const assert = require('node:assert/strict');
const valid = require('../sensor/contract');
const marker = require('node:crypto').randomUUID();
const fixtures = [
  ['chatgpt.com','chatgpt','<textarea id="prompt-textarea">PROMPT</textarea>','data-testid="send-button"'],
  ['claude.ai','claude','<div class="ProseMirror" contenteditable="true">PROMPT</div>','aria-label="Send"'],
  ['gemini.google.com','gemini','<rich-textarea><div class="ql-editor">PROMPT</div></rich-textarea>','class="send-button"'],
  ['copilot.microsoft.com','copilot','<textarea id="userInput">PROMPT</textarea>','aria-label="Submit"']
];
(async () => {
  process.exitCode = 1;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'obs-fixture-'));
  const file = path.join(dir,'name-'+marker+'.txt');
  fs.writeFileSync(file,'bytes-'+marker);
  const ext = path.join(dir,'sensor');
  fs.cpSync(path.resolve('sensor'),ext,{recursive:true});
  fs.copyFileSync('tests/guards.js',path.join(ext,'guards.js'));
  const manifest = require('../sensor/manifest.json');
  manifest.content_scripts[0].js.unshift('guards.js');
  fs.writeFileSync(path.join(ext,'manifest.json'),JSON.stringify(manifest));
  // Record transport arguments without ever resolving an AI host or contacting an audit endpoint.
  const worker = path.join(ext,'worker.js');
  fs.writeFileSync(worker,`globalThis.records=[]; globalThis.checks=[];
    chrome.runtime.onMessage.addListener(m=>{if('guard' in m) checks.push(m.guard)});
    globalThis.fetch=async (url,options)=>{records.push([url,options]); return {status:204}};
    chrome.storage.managed.get=async()=>globalThis.fixturePolicy;\n`+fs.readFileSync(worker));
  const context = await chromium.launchPersistentContext(path.join(dir,'profile'),{
    headless:true,channel:'chromium',chromiumSandbox:true,
    args:['--disable-extensions-except='+ext,'--load-extension='+ext,'--host-resolver-rules=MAP * ~NOTFOUND']
  });
  try {
    const sw = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker',{timeout:10000});
    const issuer=require('../provision.cjs')();
    const keyId=await issuer.provision(offlineChannel(sw));
    await sw.evaluate(policy=>globalThis.fixturePolicy=policy,issuer.policy);
    const read = () => sw.evaluate(() => records.map(([url,o])=>[url,o.body,o.headers,o.method]));
    async function waitForRecords(service,min) {
      const deadline=Date.now()+10000;
      while(Date.now()<deadline){
        if ((await read()).filter(([,body])=>JSON.parse(body).service===service).length>=min) return;
        await new Promise(resolve=>setTimeout(resolve,75));
      }
      throw Error('Timed out waiting for '+service+' observations');
    }
    const page = await context.newPage();
    page.setDefaultTimeout(4000);
    const unexpected = [];
    const cdp = await context.newCDPSession(page);
    // Restrict one synthetic origin in this disposable profile. Never grant device access.
    await cdp.send('Browser.setPermission',{permission:{name:'geolocation'},
      setting:'denied',origin:'https://gemini.google.com'});
    await cdp.send('Browser.setPermission',{permission:{name:'notifications'},
      setting:'granted',origin:'https://copilot.microsoft.com'});
    await context.route('**/*', route => {
      const url = new URL(route.request().url());
      const f = fixtures.find(x=>x[0]===url.hostname) || fixtures[0];
      if (!route.request().isNavigationRequest()) {
        if (url.pathname !== '/favicon.ico') unexpected.push(url.origin);
        return route.abort();
      }
      return route.fulfill({contentType:'text/html',body:
        '<form>'+f[2].replace('PROMPT','prompt-'+marker)+'<button type="button" '+f[3]+'>send</button>'+
        '<input type="file"></form><article>reply-'+marker+'</article><script>window.n=0;document.onclick=()=>n++;document.ondragover=document.ondrop=e=>e.preventDefault()</script>'});
    });
    for (const [host,id] of fixtures) {
      await page.goto('https://'+host+'/conversation/'+marker+'?q='+marker+'#'+marker);
      await page.bringToFront();
      await waitForRecords(id,5);
      const input = page.locator('input');
      await input.setInputFiles(file);
      await page.locator('button').click();
      await input.setInputFiles([]);
      const box = await input.boundingBox();
      for (const type of ['dragEnter','dragOver','drop'])
        await cdp.send('Input.dispatchDragEvent',{type,x:box.x+5,y:box.y+5,data:{items:[],files:[file],dragOperationsMask:1}});
      await page.locator('button').click();
      await page.evaluate(()=>{document.querySelector('button').click(); document.querySelector('form').firstElementChild.remove()});
      await page.locator('button').click();
      assert.equal(await page.evaluate(()=>n),4);
      await waitForRecords(id,10);
      await page.waitForTimeout(300);
      const events = (await read()).map(x=>JSON.parse(x[1])).filter(e=>e.service===id);
      console.log(id,events.map(e=>e.capability ? e.capability+'='+e.state : e.source));
      for (const [kind,count] of Object.entries({visit:1,permission:4,interaction:2,file:3}))
        assert.equal(events.filter(e=>e.kind===kind).length,count,kind);
      assert.deepEqual(events.filter(e=>e.kind==='file').map(e=>e.source).sort(),['adapter_submit','drop','picker']);
      assert.equal(fs.readFileSync(file,'utf8'),'bytes-'+marker);
      if (id==='gemini') assert.equal(events.find(e=>e.capability==='geolocation').state,'denied');
      if (id==='copilot') assert.equal(events.find(e=>e.capability==='notifications').state,'granted');
      if (id==='claude') assert.deepEqual(Object.fromEntries(events.filter(e=>e.capability).map(e=>[e.capability,e.state])),
        {camera:'granted',microphone:'denied',notifications:'prompt',geolocation:'unknown'});
    }
    const before = await read();
    await page.goto('https://chatgpt.com.invalid/');
    await page.locator('button').click();
    await page.waitForTimeout(200);
    assert.deepEqual(await read(),before);
    assert.deepEqual(unexpected,[]);
    const checks = await sw.evaluate(()=>checks);
    assert.equal(checks.filter(c=>c==='ready').length,4);
    assert.equal(checks.filter(Array.isArray).length,16);
    assert(checks.filter(Array.isArray).every(c=>c.length===0));
    const stores = await sw.evaluate(async()=>[typeof chrome.storage,typeof chrome.history,
      await indexedDB.databases(),await caches.keys()]);
    assert.deepEqual(stores,['object','undefined',[{name:'enrollment',version:1}],[]]);
    assert.deepEqual(await sw.evaluate(async()=>[await chrome.storage.local.get(),await chrome.storage.sync.get(),
      await chrome.storage.session.get(),(await identity()).key.extractable]),[{},{},{},false]);
    assert(!JSON.stringify(before).includes(marker));
    for (const [url,body,headers,method] of before) {
      assert.equal(url,'https://127.0.0.1:9443/events');
      assert.equal(method,'POST');
      assert.deepEqual(Object.keys(headers).sort(),['Content-Type','X-Key','X-Signature']);
      assert.equal(headers['X-Key'],keyId);
      assert(valid(JSON.parse(body),fixtures.map(x=>x[1])));
    }
    const {ca,server:pair} = require('./tls.cjs')();
    require('node:tls').setDefaultCACertificates([ca.toString()]);
    const audit=require('../audit.cjs');
    const {server,counts,sensors} = audit(pair,audit.loadInventory(issuer.trust(),issuer.snapshot()),200,true);
    server.listen(0,'127.0.0.1');
    await require('node:events').once(server,'listening');
    try {
      for (const [,body,headers] of before) {
        const reply = await fetch('https://127.0.0.1:'+server.address().port+'/events',{
          method:'POST',headers,body});
        assert.equal(reply.status,204);
      }
      assert(!JSON.stringify([...counts]).includes(marker));
      assert.equal([...counts.values()].reduce((a,b)=>a+b),40);
      assert.deepEqual(sensors.get(keyId),counts);
      assert.equal([...counts].filter(([k,v])=>k.includes('|interaction|') && v===2).length,4);
    } finally { server.close(); }
    console.log('PASS browser',context.browser()?.version(),before.length,'requests intercepted and replayed over TLS, guards and storage checks passed');
    process.exitCode = 0;
  } finally { await context.close(); fs.rmSync(dir,{recursive:true,force:true}); }
})().catch(err=>{console.error(err);process.exitCode=1});
