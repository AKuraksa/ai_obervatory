const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const read=f=>fs.readFileSync(path.resolve(__dirname,'..',f),'utf8');
test('Docker context is a literal closed list',()=>{
 assert(read('compose.yaml').includes('PGPASSWORD=$$APP_PASSWORD psql -h 127.0.0.1 -U obs'));
 const [deny,...list]=read('Dockerfile.dockerignore').trim().split(/\r?\n/);
 assert.equal(deny,'**');
 for(const item of list){
  assert.match(item,/^!(?:platform|sensor)\/[a-zA-Z0-9./-]+$/);
  assert(!item.includes('..'));
  assert(fs.lstatSync(path.join(__dirname,'../..',item.slice(1))).isFile());
 }
 for(const secret of ['state/credentials/bootstrap','app/secrets.key','server/.env','app/private.pem','node_modules/a.js','dist/main.js','ops/client.ticket','backups/db.sql','package-secret.json'])
  assert(!list.includes('!platform/'+secret));
 assert.match(read('Dockerfile'),/USER node\nRUN test -r issuer\.cjs/);
});
test('readiness fails after schema drift and missing table',async()=>{
 const {Store}=require('../dist/store'),{start}=require('../dist/main');
 const db=new Store(undefined,'memory://'),rand=()=>crypto.randomBytes(32).toString('hex');
 const anchor=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({format:'der',type:'spki'}).toString('base64');
 const api=await start(db,anchor,rand(),rand(),undefined,0,0);
 try{
  const ready=async()=> (await fetch('http://127.0.0.1:'+api.port+'/ready')).status;
  assert.equal(await ready(),204);
  await db.tx(c=>c.query('INSERT INTO migrations VALUES(3)'));
  assert.equal(await ready(),503);
  await db.tx(c=>c.query('DELETE FROM migrations WHERE version=3'));
  await db.tx(c=>c.query('DROP TABLE operations'));
  assert.equal(await ready(),503);
 }finally{await api.close()}
});
test('local control and privacy boundary source review',()=>{
 const service=read('windows/Service.cs'),client=read('windows/Program.cs');
 assert.match(service,/Report\(3,\+\+checkpoint\)/);
 assert.match(service,/machine\?\.GetValue\("Request"\)/);
 assert.match(client,/ResponseHeadersRead,Stop.Token/);
 assert.match(client,/AllowAutoRedirect=false/);
 assert.doesNotMatch(service+client,/Process\.Start|TcpListener|HttpListener|Invoke-Expression|ReadAsStringAsync/);
 assert.doesNotMatch(read('windows/Diagnose.ps1'),/CheckCertificateRevocationList|AcceptAll/);
});
