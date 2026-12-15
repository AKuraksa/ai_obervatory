const offlineChannel=require('./enroll.cjs');
const {chromium}=require(process.env.PW_MODULE || 'playwright-core');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const assert=require('node:assert/strict');
const {loadInventory}=require('../audit.cjs');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'obs-profiles-'));
const ext=path.resolve('sensor');
async function profile(name,exercise){
  const context=await chromium.launchPersistentContext(path.join(root,name),{
    channel:'chromium',headless:true,chromiumSandbox:true,
    args:['--disable-extensions-except='+ext,'--load-extension='+ext,'--host-resolver-rules=MAP * ~NOTFOUND']
  });
  try {
    const sw=context.serviceWorkers()[0] || await context.waitForEvent('serviceworker',{timeout:10000});
    assert.equal(await sw.evaluate(async()=>Boolean(await identity())),false);
    assert.equal(await sw.evaluate(()=>pending.size),0);
    await exercise(sw);
  } finally {await context.close()}
}
async function run(){
 const issuer=require('../provision.cjs')();
 const foreign=require('../provision.cjs')();
 const check=(sw,policy)=>sw.evaluate(async policy=>{
   chrome.storage.managed.get=async()=>policy;
   return Boolean(await identity());
 },policy);
 let first;
 await profile('a',async sw=>{
   assert(!await check(sw,issuer.policy));
   first=await issuer.provision(offlineChannel(sw));
   assert.equal(first,await issuer.provision(offlineChannel(sw)));
   const captured=await offlineChannel(sw).prove('stale-challenge');
   await assert.rejects(issuer.provision({prove:async()=>captured,
     install:async()=>assert.fail('stale proof accepted')}),/Proof rejected/);
   assert(!await check(sw,{Enabled:true}));
   assert(!await check(sw,{...issuer.policy,Enabled:false}));
   assert(!await check(sw,foreign.policy));
   assert(!await check(sw,{...issuer.policy,ApprovedKey:first}));
   assert(await check(sw,issuer.policy));
   await offlineChannel(sw).install({id:first,scope:'fleet',grant:Buffer.alloc(64).toString('base64')});
   assert(!await check(sw,issuer.policy));
   assert.equal(await issuer.provision(offlineChannel(sw)),first);
   assert(!await check(sw,{}));
 });
 await profile('a',async sw=>assert(await check(sw,issuer.policy)));
 await profile('b',async sw=>{
   assert(!await check(sw,issuer.policy));
   const second=await issuer.provision(offlineChannel(sw));
   assert.notEqual(first,second);
   assert(await check(sw,issuer.policy));
   const restricted={...issuer.policy,Scope:'profile',ApprovedKey:second};
   assert(!await check(sw,restricted));
   await issuer.provision(offlineChannel(sw),'profile');
   assert(!await check(sw,issuer.policy));
   assert(!await check(sw,{...restricted,ApprovedKey:first}));
   assert(await check(sw,restricted));
 });
 assert.equal(issuer.keys.size,2);
 const bundle=issuer.snapshot();
 const inventory=loadInventory(issuer.trust(),bundle);
 assert.deepEqual([...inventory.keys()].sort(),[...issuer.keys.keys()].sort());
 assert.throws(()=>loadInventory(foreign.trust(),bundle),/Untrusted/);
 const tampered=JSON.parse(bundle);
 tampered.entries.pop();
 assert.throws(()=>loadInventory(issuer.trust(),JSON.stringify(tampered)),/Untrusted/);
 issuer.keys.delete(first);
 assert.throws(()=>loadInventory(issuer.trust(),bundle),/deployed revision/);
 assert.equal(loadInventory(issuer.trust(),issuer.snapshot()).has(first),false);
 assert(!bundle.includes('PRIVATE'));
 console.log('PASS two keys, one fleet policy, restart, issuer isolation, denial and optional profile mode');
}
process.exitCode=1;
run().then(()=>process.exitCode=0).catch(console.error).finally(()=>fs.rmSync(root,{recursive:true,force:true}));
