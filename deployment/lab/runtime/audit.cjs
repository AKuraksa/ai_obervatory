const https = require('node:https');
const fs = require('node:fs');
const valid = require('./sensor/contract.js');
const services = ['chatgpt','claude','gemini','copilot'];
const {verify,createPublicKey,createHash} = require('node:crypto');
function loadInventory({publicPem,inventoryHash},raw) {
  const authority=createPublicKey(publicPem);
  if(authority.asymmetricKeyDetails?.namedCurve!=='prime256v1') throw Error('Expected P-256 authority');
  if(typeof raw!=='string' || raw.length>2000000) throw Error('Invalid inventory');
  const {entries,signature}=JSON.parse(raw);
  if(!Array.isArray(entries) || entries.length>10000 ||
     typeof signature!=='string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature) ||
     JSON.stringify({entries,signature})!==raw ||
     !verify('sha256',Buffer.from('obs-inventory-v1|'+JSON.stringify(entries)),
        {key:authority,dsaEncoding:'ieee-p1363'},Buffer.from(signature,'base64')))
    throw Error('Untrusted inventory');
  if(createHash('sha256').update(JSON.stringify(entries)).digest('hex')!==inventoryHash)
    throw Error('Inventory does not match the deployed revision');
  const keys=new Map();
  for(const entry of entries){
    if(typeof entry!=='string' || entry.length!==124) throw Error('Invalid public key');
    const der=Buffer.from(entry,'base64');
    const pub=createPublicKey({key:der,format:'der',type:'spki'});
    const id=createHash('sha256').update(der).digest('hex');
    if(pub.asymmetricKeyDetails?.namedCurve!=='prime256v1' || keys.has(id) ||
       pub.export({type:'spki',format:'der'}).toString('base64')!==entry) throw Error('Invalid public key');
    keys.set(id,pub);
  }
  return keys;
}
function audit(tls, keys=new Map(), limit=200, perSensor=false) {
  const counts = new Map(), seen = new Map();
  const sensors=new Map();
  let remaining=limit;
  const server = https.createServer({...tls, requestTimeout:5000, maxHeaderSize:4096}, (req,res) => {
    const end = status => { res.writeHead(status, {'Content-Length':'0'}); res.end(); };
    if (remaining-- <= 0) return end(429);
    if (req.url !== '/events' || req.method !== 'POST' ||
        req.headers['content-type'] !== 'application/json' || req.headers['content-encoding']) return end(400);
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size <= 1024) chunks.push(chunk);
      else if (!res.writableEnded) end(413);
    });
    req.on('end', () => {
      if (size > 1024) return;
      try {
        const bytes=Buffer.concat(chunks);
        const raw = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
        const e = JSON.parse(raw);
        if (!valid(e,services) || JSON.stringify(e) !== raw) return end(400);
        const key=keys.get(req.headers['x-key']);
        const signature=req.headers['x-signature'];
        if (!key || !/^[A-Za-z0-9+/]{86}==$/.test(signature) ||
            !verify('sha256',bytes,{key,dsaEncoding:'ieee-p1363'},Buffer.from(signature,'base64'))) return end(401);
        const digest=createHash('sha256').update(bytes).digest('hex');
        if (seen.has(e.id) && seen.get(e.id).digest!==digest) return end(409);
        if (!seen.has(e.id)) {
          if (seen.size >= 10000) return end(429);
          seen.set(e.id,{digest,day:e.day});
          const bucket = [e.day,e.service,e.kind,e.source,e.state,e.capability,e.type,e.size].join('|');
          counts.set(bucket,(counts.get(bucket) || 0)+1);
          if (perSensor) {
            const handle=req.headers['x-key'];
            if (!sensors.has(handle)) sensors.set(handle,new Map());
            const group=sensors.get(handle);
            group.set(bucket,(group.get(bucket)||0)+1);
          }
        }
        end(204);
      } catch { end(400); }
    });
  });
  server.setTimeout(6000,s=>s.destroy());
  const reset=setInterval(()=>{remaining=limit},10000);
  reset.unref();
  const purge = setInterval(() => {
    const oldest=new Date(Date.now()-86400000).toISOString().slice(0,10);
    for (const [id,item] of seen) if(item.day<oldest) seen.delete(id);
    counts.clear();
    sensors.clear();
  },86400000);
  purge.unref();
  server.on('close', () => {clearInterval(purge);clearInterval(reset)});
  return {server,counts,sensors};
}
module.exports = audit;
module.exports.loadInventory=loadInventory;
if (require.main === module) {
  const keys=loadInventory(JSON.parse(fs.readFileSync(process.argv[4],'utf8')),fs.readFileSync(process.argv[5],'utf8'));
  const {server,counts} = audit({key:fs.readFileSync(process.argv[2]),cert:fs.readFileSync(process.argv[3])},keys);
  server.listen(9443,'127.0.0.1');
  process.on('SIGINT', () => { console.log(Object.fromEntries(counts)); server.close(); });
}
