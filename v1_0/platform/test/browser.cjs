// Real MV3 worker, temporary profile trust, isolated fixture and local HTTPS only.
const {chromium}=require(process.env.PW_MODULE||'playwright-core');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),https=require('node:https');
const assert=require('node:assert/strict'),{once}=require('node:events');
const {start}=require('../dist/main'),{Store}=require('../dist/store'),issuer=require('../issuer.cjs');
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'obs-e2e-')),profile=path.join(temp,'profile'),ext=path.join(temp,'sensor');
const random=()=>crypto.randomBytes(32).toString('hex');
const launch=withSensor=>chromium.launchPersistentContext(profile,{channel:'chromium',headless:process.env.GUI_TEST!=='1',chromiumSandbox:true,
  ignoreDefaultArgs:['--disable-extensions'],
  args:['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',...(withSensor?['--disable-extensions-except='+ext,'--load-extension='+ext]:[])]});
async function run(){
 const tls=require('../../tests/tls.cjs')(),dir=path.join(temp,'ra'),anchor=issuer.init(dir);
 const admin=random(),viewer=random(),marker=random();
 const ra=issuer.listener(dir,tls.server);
 let api,ctx,ui,web;
 try{
  ra.listen(0,'127.0.0.1');await once(ra,'listening');
  api=await start(new Store(undefined,path.join(temp,'data')),anchor,admin,viewer,tls.server,0,0);
  process.env.MANAGEMENT_URL='http://127.0.0.1:'+api.management;
  const origin='https://127.0.0.1:'+api.port;
  require('../package-sensor.cjs')(ext,origin,'https://127.0.0.1:'+ra.address().port,anchor,'local',issuer.issue(dir,'local'),true);
  ctx=await launch(false);
  await ctx.pages()[0].goto('chrome://certificate-manager/localcerts');
  await ctx.pages()[0].waitForTimeout(1000);
  await ctx.close();ctx=null;
  const db=new (require('node:sqlite').DatabaseSync)(path.join(profile,'Default','ServerCertificate'),{open:true});
  const der=new crypto.X509Certificate(tls.ca).raw;
  db.prepare('INSERT INTO certificates(sha256hash_hex,der_cert,trust_settings) VALUES(?,?,?)')
    .run(crypto.createHash('sha256').update(der).digest('hex'),der,Buffer.from([10,2,8,3]));
  db.close();
  ctx=await launch(true);
  const page=ctx.pages()[0];page.setDefaultTimeout(10000);
  await page.goto('chrome://certificate-manager/localcerts');
  await page.waitForTimeout(3500);
  console.log('Profile contains temporary CA',await page.locator('body').evaluate(body=>{
    const texts=[];
    function walk(node){
      if(node.nodeType===3&&node.textContent.trim()==='EphemeralLab')texts.push(true);
      for(const child of node.childNodes)walk(child);
      if(node.shadowRoot)walk(node.shadowRoot);
    }
    walk(body);return !!texts.length;
  }));
  const worker=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:10000});
  worker.on('console',m=>{if(m.type()==='error')console.log('worker error')});
  const cdp=await ctx.newCDPSession(page);
  await cdp.send('Security.enable');
  cdp.on('Security.visibleSecurityStateChanged',({visibleSecurityState:v})=>{
    const leaf=v.certificateSecurityState?.certificate?.[0];
    if(leaf)console.log('Matches expected lab leaf',Buffer.from(leaf,'base64').equals(new crypto.X509Certificate(tls.server.cert).raw));
  });
  await page.goto(origin+'/health').catch(async e=>{
    if(!e.message.includes('ERR_ABORTED')){
      await page.waitForTimeout(500);
      const {tableNames}=await cdp.send('Network.getCertificate',{origin}).catch(()=>({}));
      if(tableNames?.length)console.log('Cached leaf matches',Buffer.from(tableNames[0],'base64').equals(new crypto.X509Certificate(tls.server.cert).raw));
      throw e;
    }
  });
  for(let i=0;i<60&&!await worker.evaluate(async()=>!!await identity());i++)await page.waitForTimeout(150);
  assert(await worker.evaluate(async()=>!!await identity()),'automatic enrollment failed');
  console.log('PASS profile-only trust and autonomous enrollment');
  const sent=[];
  ctx.on('request',req=>{if(req.url()===origin+'/events')sent.push(req.postData())});
  await page.route(origin+'/fixture/',r=>r.fulfill({contentType:'text/html',body:
    '<form><textarea id="prompt-textarea">'+marker+'</textarea><input type="file"><button type="button" data-testid="send-button">Send</button></form><article>'+marker+'</article>'}));
  await page.goto(origin+'/fixture/');
  await page.bringToFront();
  for(let i=0;i<60&&sent.length<5;i++)await page.waitForTimeout(100);
  const file=path.join(temp,marker+'.txt');fs.writeFileSync(file,marker);
  await page.locator('input').setInputFiles(file);
  await page.locator('button').click();
  for(let i=0;i<80&&(sent.length<8||await worker.evaluate(()=>pending.size));i++)await page.waitForTimeout(150);
  assert.equal(sent.length,8);assert(!sent.join('').includes(marker));
  const report=await (await fetch(process.env.MANAGEMENT_URL+'/report',{headers:{authorization:'Bearer '+viewer}})).json();
  assert.equal(report.rows.reduce((a,r)=>a+r.n,0),8);assert(!JSON.stringify(report).includes(marker));
  console.log('PASS 8 direct browser events persisted, no canary in observed requests or report');
  await ctx.close();ctx=await launch(true);
  const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:10000});
  assert(await sw.evaluate(async()=>!!await identity()),'restart failed');
  web=require('next')({dev:false,dir:path.resolve(__dirname,'..')});await web.prepare();
  ui=https.createServer(tls.server,web.getRequestHandler());ui.listen(0,'127.0.0.1');await once(ui,'listening');
  const consolePage=ctx.pages()[0];consolePage.setDefaultTimeout(12000);
  await consolePage.goto('https://127.0.0.1:'+ui.address().port);
  await consolePage.locator('input').fill(viewer);
  await consolePage.locator('button').click();
  await consolePage.getByRole('heading',{name:'Overview'}).waitFor();
  await consolePage.getByText('chatgpt',{exact:true}).waitFor();
  for(const name of ['File Exposure','Coverage','Sensors','Administration','System Health']){
    await consolePage.getByRole('link',{name,exact:true}).click();
    await consolePage.getByRole('heading',{name,exact:true}).first().waitFor();
    if(name==='File Exposure')await consolePage.getByText('adapter_submit').waitFor();
    if(name==='Sensors')await consolePage.getByText('Key details require administrator access.').waitFor();
  }
  console.log('PASS browser restart, Next console, report, coverage and read-only views');
 }finally{
  await ctx?.close();ui?.close();await web?.close();ra.close();await api?.close();
  fs.rmSync(temp,{recursive:true,force:true});
 }
}
run().then(()=>process.exit(0)).catch(e=>{console.error(e.message.slice(0,250));process.exit(1)});
