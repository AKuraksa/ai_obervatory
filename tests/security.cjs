const assert = require('node:assert/strict');
const fs = require('node:fs'), vm = require('node:vm'), https = require('node:https');
const {once} = require('node:events');
const audit = require('../audit.cjs');
const source = name => fs.readFileSync('sensor/'+name,'utf8');
const manifest = JSON.parse(source('manifest.json'));
const services = ['chatgpt','claude','gemini','copilot'];
const valid = require('../sensor/contract');
const marker = crypto.randomUUID();
const listen = async server => {
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  return 'https://127.0.0.1:'+server.address().port+'/events';
};
async function test() {
  assert.deepEqual(manifest.permissions,['storage']);
  assert.equal(manifest.incognito,'not_allowed');
  assert.deepEqual(manifest.host_permissions,['https://127.0.0.1/*']);
  assert.deepEqual(manifest.content_scripts[0].matches,['https://chatgpt.com/*','https://claude.ai/*',
    'https://gemini.google.com/*','https://copilot.microsoft.com/*']);
  for (const f of fs.readdirSync('sensor').filter(f=>f.endsWith('.js'))) {
    assert.doesNotMatch(source(f),/clipboard|innerText|textContent|innerHTML|\.value\b|\.name\b|FileReader|arrayBuffer|\.stream\(|\.slice\.call|\.history|\.storage\.(?!managed\.get|onChanged\.addListener)|localStorage|caches\.|\.write\(|eval\(|XMLHttpRequest|sendBeacon|\.href|\.pathname|\.search|\.hash|preventDefault|stopPropagation|postMessage|WebSocket|\.json\(|\.text\(/i);
    if(f!=='identity.js') assert.doesNotMatch(source(f),/indexedDB/);
  }
  console.log('PASS manifest and forbidden API review guards');
  const {ca,server:pair,client,other} = require('./tls.cjs')();
  require('node:tls').setDefaultCACertificates([ca.toString()]);
  const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  const {server,counts} = audit(pair,new Map([['lab',require('node:crypto').KeyObject.from(keys.publicKey)]]));
  const endpoint = await listen(server);
  const sender = {id:'lab',origin:'https://chatgpt.com',frameId:0,tab:{incognito:false}};
  const visit = {kind:'visit',source:'document',confidence:'observed'};
  let handler, target = endpoint, sent = [], tasks = [];
  let headers;
  const ctx = vm.createContext({crypto,AbortSignal,AbortController,TextEncoder,btoa,setTimeout:fn=>setImmediate(fn),
    chrome:{storage:{onChanged:{addListener(){}}},runtime:{id:'lab',onMessage:{addListener:fn=>handler=fn}}},
    importScripts:(...names)=>names.forEach(n=>vm.runInContext(source(n),ctx)),
    fetch:(url,opts)=>{
      assert.equal(url,'https://127.0.0.1:9443/events');
      assert.equal(opts.redirect,'error'); assert.equal(opts.credentials,'omit');
      assert.equal(opts.referrerPolicy,'no-referrer');
      sent.push(opts.body);
      headers=opts.headers;
      const p = fetch(target,opts); tasks.push(p); return p;
    }});
  vm.runInContext(source('worker.js'),ctx);
  ctx.identity=async()=>({key:keys.privateKey,id:'lab'});
  const send=()=>new Promise(resolve=>handler(visit,sender,resolve));
  const post = body => fetch(endpoint,{method:'POST',headers,body});
  try {
    for (const bad of [{origin:'https://claude.ai.invalid'},{frameId:1},{id:'other'}]) handler(visit,{...sender,...bad});
    handler({...visit,extra:marker},sender);
    assert.equal(sent.length,0);
    await send();
    assert.equal((await tasks.pop()).status,204);
    const raw = sent[0], e = JSON.parse(raw);
    assert(valid(e,services));
    assert.equal((await post(raw)).status,204);
    assert.equal([...counts.values()][0],1);
    for (const body of [raw.replace('{','{"v":1,'),'{','[]',JSON.stringify({...e,filename:marker}),
      JSON.stringify({...e,service:'other'}),JSON.stringify({...e,state:'confirmed'}),JSON.stringify({...e,day:'1900-01-01'})]) {
      const response = await post(body);
      assert.equal(response.status,400); assert.equal(await response.text(),'');
    }
    assert.equal((await post('x'.repeat(1025))).status,413);
    assert.equal((await fetch(endpoint)).status,400);
    assert(!JSON.stringify([sent,[...counts]]).includes(marker));
    console.log('PASS real TLS POST, deduplication, sender, size, method, strict schema and aggregate privacy');
    for (const status of [301,302,303,307,308,200]) {
      let hits=0;
      const evil = https.createServer(pair,(req,res)=>{
        hits++;res.writeHead(status,{Location:'/redirected','Content-Type':'application/javascript'});
        res.end('globalThis.compromised=true');
      });
      target = await listen(evil);
      try {
        await send();
        const promise = tasks.pop();
        if (status===200) await promise; else await assert.rejects(promise);
        assert.equal(hits,status===200?1:3); assert.equal(ctx.compromised,undefined);
      } finally { evil.close(); }
    }
    let bodyRead = false;
    ctx.fetch = async () => ({body:{async cancel(){}},text(){bodyRead=true},json(){bodyRead=true}});
    await send();
    await new Promise(resolve=>setImmediate(resolve));
    assert(!bodyRead);
    console.log('PASS redirects 301/302/303/307/308, hostile body and no application parsing');
    const peers = [];
    const gate = https.createServer({...pair,ca,requestCert:true,rejectUnauthorized:true},(req,res)=>{
      peers.push(req.socket.getPeerCertificate().serialNumber);res.writeHead(204);res.end();
    });
    const url = await listen(gate);
    try {
      const connect = identity => new Promise((resolve,reject)=>{
        https.request(url,{method:'POST',agent:false,ca,...identity},res=>{res.resume();resolve(res.statusCode)})
          .on('error',reject).end();
      });
      await assert.rejects(connect({}));
      assert.equal(await connect(client),204); assert.equal(await connect(other),204);
      assert.equal(new Set(peers).size,2);
      console.log('PASS mTLS two ephemeral client identities and missing-certificate rejection');
    } finally { gate.close(); }
  } finally { server.close(); }
}
test().catch(error=>{console.error(error);process.exitCode=1});
