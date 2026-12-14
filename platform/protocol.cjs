const crypto = require('node:crypto');
const browser = require('../sensor/contract.js');
const registry=require('./registry.cjs'),project=require('./contract23.js');
const web = ['chatgpt','claude','gemini','copilot'];
const tools = ['cursor','windsurf','ollama','lmstudio','gpt4all','chatgpt-desktop','claude-desktop'];
const extensions=['github-copilot','cline','continue','roo-code'];
const rules = {
  running:['cim','inferred',tools],
  cli:['npm','observed',registry.entries.filter(x=>x.pkg).map(x=>x.id)],
  installed:['package','observed',tools],
  extension:['managed_extension','observed',extensions],
  coverage:['probe','observed',['available','partial','unsupported']]
};
function normalize(e,scope){
  if(e?.v===3)return project(e,scope,browser,Object.values(registry.origins),registry.entries);
  if(scope!=='endpoint'){
    if(!['fleet','profile','local'].includes(scope)||!browser(e,web))return;
    return ['browser',e.service,e.kind,e.source,e.type||e.capability||'',e.size||'',e.state||'',e.confidence];
  }
  if(!e||Object.keys(e).sort().join()!=='confidence,day,id,kind,registry,sensor,service,source,v'||
     e.v!==2||typeof e.kind!=='string'||!Object.hasOwn(rules,e.kind)||
     !browser({...e,v:1,kind:'visit',source:'document',confidence:'observed',service:'chatgpt'},web))return;
  const [source,confidence,allowed]=rules[e.kind];
  if(source===e.source && e.confidence===confidence && allowed.includes(e.service))
    return ['windows',e.service,e.kind,source,'','','',confidence];
}
function key(spki){
  if(typeof spki!=='string'||!/^[A-Za-z0-9+/]{122}==$/.test(spki))throw Error('key');
  const k=crypto.createPublicKey({key:Buffer.from(spki,'base64'),type:'spki',format:'der'});
  if(k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||k.export({format:'der',type:'spki'}).toString('base64')!==spki)throw Error('curve');
  return k;
}
const digest=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const verify=(k,data,sig)=>typeof sig==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(sig)&&
 crypto.verify('sha256',Buffer.from(data),{key:k,dsaEncoding:'ieee-p1363'},Buffer.from(sig,'base64'));
function authenticate(body,h,issuer){
  try{
    const e=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));
    if(!Buffer.from(JSON.stringify(e)).equals(body))return 400;
    const scope=h['x-scope'], fields=normalize(e,scope);
    if(!fields)return 400;
    const spki=h['x-public'],id=digest(Buffer.from(spki,'base64'));
    if(id!==h['x-key']||!verify(issuer,'obs-enroll-v1|'+scope+'|'+id,h['x-grant'])||
      !verify(key(spki),body,h['x-signature']))return 401;
    const hostname=h['x-node'],stamp=h['x-node-time'],proof=h['x-node-proof'];
    let inventory;
    if([hostname,stamp,proof].some(x=>x!==undefined)){
      if(!['endpoint','linux','darwin','network'].includes(scope)||typeof hostname!=='string'||
         !/^(?=.*[a-zA-Z])[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(hostname)||
         typeof stamp!=='string'||!/^\d{13}$/.test(stamp)||Math.abs(Date.now()-Number(stamp))>300000)return 400;
      if(!verify(key(spki),'obs-node-v1|'+e.id+'|'+stamp+'|'+hostname,proof))return 401;
      inventory={hostname,stamp:Number(stamp)};
    }
    return {id,fields,uuid:e.id,day:e.day,hash:digest(body),inventory};
  }catch{return 400}
}
module.exports={normalize,authenticate,key,digest,verify,web,tools,extensions};
