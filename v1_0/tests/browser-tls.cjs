const offlineChannel=require('./enroll.cjs');
// Simulated authorization only. No interception of worker fetch or trust overrides.
const { chromium } = require(process.env.PW_MODULE || 'playwright-core');
const assert = require('node:assert/strict');
const path = require('node:path');
const { once } = require('node:events');
const { server } = require('../audit.cjs')(require('./tls.cjs')().server);

async function run() {
  let connections = 0, rejected = 0, requests = 0;
  server.on('connection', () => connections++);
  server.on('tlsClientError', () => rejected++);
  server.on('request', () => requests++);
  server.listen(9443, '127.0.0.1');
  await once(server, 'listening');
  let context;
  try {
    const ext = path.resolve('sensor');
    context = await chromium.launchPersistentContext('', {
      headless:true, channel:'chromium', chromiumSandbox:true,
      args:['--disable-extensions-except='+ext, '--load-extension='+ext,
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']
    });
    let certFailures=0;
    context.on('requestfailed',req=>{
      if(req.url()==='https://127.0.0.1:9443/events' && req.failure()?.errorText.includes('ERR_CERT_AUTHORITY_INVALID')) certFailures++;
    });
    const sw=context.serviceWorkers()[0] || await context.waitForEvent('serviceworker',{timeout:10000});
    const page = await context.newPage();
    await page.route('**/*', route => route.request().url() === 'https://chatgpt.com/' ?
      route.fulfill({contentType:'text/html',body:
        '<form><textarea id="prompt-textarea"></textarea><button type="button" data-testid="send-button">Send</button></form>'+
        '<script>window.clicks=0;document.onclick=()=>clicks++</script>'}) : route.abort());
    await page.goto('https://chatgpt.com/');
    await page.bringToFront();
    await page.locator('button').click({timeout:5000});
    await page.waitForTimeout(500);
    assert.equal(connections,0);
    const issuer=require('../provision.cjs')();
    await issuer.provision(offlineChannel(sw));
    await page.reload();
    await page.waitForTimeout(500);
    assert.equal(connections,0);
    await sw.evaluate(policy=>{chrome.storage.managed.get=async()=>policy},issuer.policy);
    await page.reload();
    await page.waitForTimeout(500);
    await page.locator('button').click({timeout:5000});
    for (let i=0; i<50 && !rejected; i++) await page.waitForTimeout(100);
    await page.locator('button').click({timeout:5000});
    await page.waitForTimeout(500);
    assert.equal(await page.evaluate(()=>clicks),2);
    console.log({connections,rejected,requests,certFailures});
    assert(connections>0);
    assert.equal(requests,0);
    assert(rejected>0 || certFailures>0);
    console.log('PASS no-policy silence, untrusted listener saw connections but no HTTP, clicks unaffected');
  } finally {
    await context?.close();
    server.close();
  }
}
process.exitCode=1;
run().then(()=>{process.exitCode=0}).catch(console.error);
