// Offline packaging check. No network, browser, policy or trust-store operation.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawn}=require('node:child_process'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const {setTimeout:pause}=require('node:timers/promises');
const audit=require('./runtime/audit.cjs');
async function main(host){
 const parent=fs.mkdtempSync(path.join(os.tmpdir(),'obs-package-'));
 const base=path.join(parent,'run');
 const child=spawn(process.execPath,[path.join(__dirname,'issue.cjs'),host,'2',base],{windowsHide:true,stdio:'inherit'});
 const done=new Promise(resolve=>child.once('exit',resolve));
 try{
  for(let i=1;i<=2;i++){
   const file=k=>path.join(base,'exchange',i+'-'+k+'.json');
   for(let j=0;j<100&&!fs.existsSync(file('challenge'));j++)await pause(50);
   const {challenge}=JSON.parse(fs.readFileSync(file('challenge')));
   const {privateKey,publicKey}=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
   const proof={
    spki:Array.from(publicKey.export({format:'der',type:'spki'})),
    signature:Array.from(crypto.sign('sha256',Buffer.from('obs-proof-v1|'+challenge),{key:privateKey,dsaEncoding:'ieee-p1363'}))
   };
   fs.writeFileSync(file('proof')+'.part',JSON.stringify(proof));
   fs.renameSync(file('proof')+'.part',file('proof'));
  }
  assert.equal(await done,0);
  const read=f=>fs.readFileSync(path.join(base,f),'utf8');
  const keys=audit.loadInventory(JSON.parse(read('private/trust.json')),read('private/inventory.json'));
  assert.equal(keys.size,2);
  const cfg=JSON.parse(read('client/deployment.json'));
  assert.match(cfg.id,/^[a-p]{32}$/);
  assert.match(cfg.policy.Authority,/^[a-zA-Z0-9+/]{122}==$/);
  for(const slot of [1,2]){
    const {scope,grant,id}=JSON.parse(read('exchange/'+slot+'-grant.json'));
    assert.equal(scope,'fleet');assert(keys.has(id));
    const key=crypto.createPublicKey({key:Buffer.from(cfg.policy.Authority,'base64'),type:'spki',format:'der'});
    assert(crypto.verify('sha256',Buffer.from('obs-enroll-v1|fleet|'+id),{key,dsaEncoding:'ieee-p1363'},Buffer.from(grant,'base64')));
  }
  const m=JSON.parse(read('client/sensor/manifest.json'));
  const origin='https://'+host;
  assert.equal(cfg.host,host);
  const check=require(path.join(base,'client/profile.cjs'));
  const slot=path.join(parent,'profiles','chrome-1');
  assert.throws(()=>check(slot,cfg.id,false));
  fs.mkdirSync(slot,{recursive:true});
  assert.throws(()=>check(slot,cfg.id,false));
  check(slot,cfg.id,true);
  check(slot,cfg.id,false);
  check(slot,cfg.id,true);
  const wrong=(cfg.id[0]==='a'?'b':'a')+cfg.id.slice(1);
  for(const init of [true,false])assert.throws(()=>check(slot,wrong,init));
  assert.equal(fs.readFileSync(path.join(slot,'lab-owner'),'utf8'),cfg.id);
  const other=path.join(parent,'profiles','msedge-2');
  check(other,cfg.id,true);
  fs.unlinkSync(path.join(other,'lab-owner'));
  fs.writeFileSync(path.join(other,'existing'),'synthetic');
  assert.throws(()=>check(other,cfg.id,true));
  assert.deepEqual(fs.readdirSync(other),['existing']);
  console.log('PASS profile initialization, reuse and ownership rejection');
  assert.deepEqual(m.host_permissions,[origin+'/*']);
  assert.deepEqual(m.content_scripts[0].matches,[origin+'/fixture/']);
  assert(m.content_security_policy.extension_pages.endsWith('connect-src '+origin));
  assert(read('client/sensor/registry.js').includes(JSON.stringify(origin)));
  assert(read('client/sensor/transport.js').includes(origin+'/events'));
  assert.equal(require(path.join(base,'client/endpoint.cjs'))(host),host==='audit.test'?'dns':'ip');
  for(const item of fs.readdirSync(path.join(base,'client/sensor'))){
    assert.doesNotMatch(read('client/sensor/'+item),/127\.0\.0\.1|chatgpt\.com|claude\.ai|gemini\.google|copilot\.microsoft|BEGIN .*PRIVATE KEY/);
  }
  console.log('PASS offline assembly, 2 independent proofs, grants and inventory, fixture-only sensor');
 }finally{
  if(child.exitCode===null){child.kill();await done}
  fs.rmSync(parent,{recursive:true,force:true});
 }
}
const kind=require('./endpoint.cjs');
for(const ip of ['10.0.0.1','172.16.0.1','172.31.255.1','192.168.10.2'])assert.equal(kind(ip),'ip');
for(const bad of ['127.0.0.1','172.15.1.1','172.32.0.1','8.8.8.8','10.00.0.1','192.168.1.256','10.1','::1','https://audit.test','audit.test:443','*.test'])assert.throws(()=>kind(bad));
main('10.77.40.10').then(()=>main('audit.test')).catch(e=>{console.error(e);process.exitCode=1});
