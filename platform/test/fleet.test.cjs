const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {authenticate,key,digest}=require('../protocol.cjs'),{Store}=require('../dist/store');
const pair=()=>crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const ca=pair(),pub=p=>p.publicKey.export({format:'der',type:'spki'}).toString('base64');
const sign=(p,value)=>crypto.sign('sha256',Buffer.from(value),{key:p.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
function sample(p,hostname,when=Date.now()){
 const spki=pub(p),id=digest(Buffer.from(spki,'base64'));
 const e={v:2,sensor:1,registry:1,id:crypto.randomUUID(),day:new Date().toISOString().slice(0,10),kind:'coverage',source:'probe',service:'available',confidence:'observed'};
 const body=Buffer.from(JSON.stringify(e));
 const h={'x-key':id,'x-public':spki,'x-scope':'endpoint','x-signature':sign(p,body),'x-grant':sign(ca,'obs-enroll-v1|endpoint|'+id),
 'x-node':hostname,'x-node-time':String(when),'x-node-proof':sign(p,'obs-node-v1|'+e.id+'|'+when+'|'+hostname)};
 return patch=>authenticate(body,{...h,...patch},key(pub(ca)));
}
test('F01 authenticated inventory, duplicate names, rename, replay, suppression and revocation',async()=>{
 const p=pair(),q=pair(),db=new Store(undefined,'memory://'),now=Date.now();
 try{
  await db.migrate();await db.migrate();
  const first=sample(p,'LAB-PC-017',now);
  assert.equal(first({'x-node':'OTHER'}),401);
  for(const name of ['bad.foo','10.1.1.1','a/b','a@b','-bad','x'.repeat(64),'<img>',''])assert.equal(sample(p,name)(),400);
  assert.equal(sample(p,'PC',now-600000)(),400);
  assert.equal(await db.accept(first()),204);
  assert.equal(await db.accept(sample(q,'LAB-PC-017')()),204);
  assert.equal((await db.report('admin')).keys.filter(k=>k.hostname==='LAB-PC-017').length,2);
  assert.equal(await db.accept(sample(p,'LAB-PC-018',now+10)()),204);
  await db.accept(first());await db.accept(sample(p,'STALE',now-1)());
  const r=await db.report('admin');
  assert.equal(r.keys.find(k=>k.handle===first().id).hostname,'LAB-PC-018');
  assert.equal(r.rows[0].n,4);assert(!JSON.stringify(r.rows).includes('LAB-PC'));
  assert(!JSON.stringify(await db.report('viewer')).includes('LAB-PC'));
  await db.revoke(first().id);
  assert.equal(await db.accept(sample(p,'REVOKED')()),403);
  assert.equal((await db.report('admin')).keys.find(k=>k.handle===first().id).hostname,null);
 }finally{await db.close()}
});
