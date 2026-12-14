// One run per system timer tick. Private working directory, read-only policy.
const fs=require('node:fs'),crypto=require('node:crypto'),https=require('node:https');
const {normalize,digest,key,verify}=require('./protocol.cjs');
const {entries}=require('./registry.cjs'),{identify,network,envelope}=require('./channels.cjs');
const load=(f,max=131072)=>{
 const s=fs.lstatSync(f);
 if(!s.isFile()||s.size>max)throw Error();
 return fs.readFileSync(f,'utf8').trim();
};
function save(f,data){
 const tmp=f+'.'+crypto.randomUUID();
 fs.writeFileSync(tmp,JSON.stringify(data),{mode:0o600,flag:'wx'});
 fs.renameSync(tmp,f);
}
function probe(scope,root,input=root+"/domains"){
 if(scope==='network')return [...new Set(load(input,4096).split(/\r?\n/))].map(network).filter(Boolean);
 const result=[{service:'partial',kind:'coverage',source:'probe',confidence:'observed'}];
 for(const item of entries){
  if(!item.pkg&&!item.extension)continue;
  const dirs=item.pkg?['/usr/local/lib/node_modules/','/usr/lib/node_modules/','/opt/homebrew/lib/node_modules/']:['/opt/observatory-extensions/'];
  for(const dir of dirs){
   try{
    const path=dir+(item.pkg||item.extension.toLowerCase())+'/package.json';
    if(fs.realpathSync(path)!==path)continue;
    const signal=identify(item.id,JSON.parse(load(path,524288)));
    if(signal){result.push(signal);break}
   }catch{}
  }
 }
 for(const file of ['/usr/bin/ollama','/usr/local/bin/ollama','/opt/homebrew/bin/ollama']){
  try{
   const st=fs.lstatSync(file);
   if(st.isFile()&&st.uid===0&&(st.mode&0o022)===0&&(st.mode&0o111)){
    result.push({kind:'installed',source:'binary',confidence:'inferred',service:'ollama'});break
   }
  }catch{}
 }
 return result;
}
function restore(raw,id,scope,now){
 if(!raw||raw.owner!==id||!Array.isArray(raw.items)||raw.items.length>256||!Number.isSafeInteger(raw.next)||raw.next>now+3600000||
 !Number.isInteger(raw.attempt)||raw.attempt<0||raw.attempt>9)throw Error();
 raw.items=raw.items.filter(x=>x&&Number.isSafeInteger(x.at)&&x.at<=now&&now-x.at<86400000&&normalize(x.event,scope));
 return raw;
}
async function run(root){
 process.umask(0o077);
 const config=()=>load(root+'/policy',2048);
 const original=config(),{host,scope,enabled,anchor}=JSON.parse(original);
 if(enabled!==true)return;
 if(process.getuid()===0||!(scope===process.platform||scope==='network')||!['linux','darwin','network'].includes(scope))throw Error();
 require('../deployment/lab/endpoint.cjs')(host);
 const authority=key(anchor);
 const allowed=()=>config()===original;
 const ca=load(root+'/root.pem'),crl=load(root+'/current.pem');
 function post(enroll,body,headers={}){
  return new Promise((ok,no)=>{
   if(!allowed())return no(Error());
   const req=https.request({hostname:host,port:enroll?9444:9443,method:'POST',path:enroll?'/enroll':'/events',
    agent:false,ca,crl,signal:AbortSignal.timeout(8000),headers:{...headers,'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)}},r=>{
    if(r.statusCode!==(enroll?200:204)){r.destroy();return no(Error())}
    if(!enroll){r.destroy();return ok()}
    let data='';
    r.on('error',no);r.on('data',chunk=>{data+=chunk;if(data.length>512){r.destroy();no(Error())}});
    r.on('end',()=>{try{ok(JSON.parse(data).grant)}catch{no(Error())}});
   });
   req.on('error',no);req.end(body);
  });
 }
 if(!fs.existsSync('identity')){
  if(fs.existsSync('grant')||fs.existsSync('queue'))throw Error();
  save('identity',crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey.export({format:'jwk'}));
 }
 const priv=crypto.createPrivateKey({key:JSON.parse(load('identity')),format:'jwk'});
 const pub=crypto.createPublicKey(priv).export({format:'der',type:'spki'}),id=digest(pub),spki=pub.toString('base64');
 const sign=s=>crypto.sign('sha256',Buffer.from(s),{key:priv,dsaEncoding:'ieee-p1363'}).toString('base64');
 let grant;
 if(fs.existsSync('grant'))grant=JSON.parse(load('grant'));
 else{
  const token=load(root+'/ticket',80);
  if(!/^[a-f0-9]{64}$/.test(token))throw Error();
  grant=await post(true,JSON.stringify({token,spki,proof:sign('obs-proof-v1|'+token)}));
 }
 if(!verify(authority,'obs-enroll-v1|'+scope+'|'+id,grant)||!allowed())throw Error();
 save('grant',grant);
 const now=Date.now();
 const q=restore(fs.existsSync('queue')?JSON.parse(load('queue')):{owner:id,attempt:0,next:0,items:[]},id,scope,now);
 const source=scope==='network'&&fs.existsSync(root+'/source')?load(root+'/source',16):'dns';
 if(!['dns','pihole','opnsense','wazuh'].includes(source))throw Error();
 const input=source==='dns'?root+'/domains':'/var/lib/obs-source/domains';
 const stamp=scope==='network'&&fs.existsSync(input)?fs.lstatSync(input).mtimeMs:undefined;
 const evidence=scope==='network'?(stamp===undefined||stamp===q.stamp?[]:probe(scope,root,input).map(x=>({...x,source}))):probe(scope,root);
 if(scope==='linux'&&fs.existsSync(root+'/enable-counter')){
  const counter=require('./channels.cjs').inference(load(root+'/tokens.prom',80),q.previous);
  if(counter.signal)evidence.push(counter.signal);
  q.previous=counter.current;
 }else delete q.previous;
 q.stamp=stamp;
 for(const signal of evidence){
  const event=envelope(signal,now);
  if(!normalize(event,scope))throw Error();
  q.items.push({event,at:now});
 }
 q.items=q.items.slice(-256);save('queue',q);
 if(now>=q.next)for(let i=0;i<32&&q.items.length;i++){
  const body=JSON.stringify(q.items[0].event);
  try{
   const hostLabel=require('node:os').hostname().split('.')[0];
   const stamp=String(Date.now()),headers={};
   if((q.named!==digest(hostLabel)||!Number.isSafeInteger(q.refresh)||now>=q.refresh)&&/^(?=.*[A-Za-z])[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(hostLabel)){
    headers['X-Node']=hostLabel;headers['X-Node-Time']=stamp;
    headers['X-Node-Proof']=sign('obs-node-v1|'+q.items[0].event.id+'|'+stamp+'|'+hostLabel);
   }
   await post(false,body,{...headers,'X-Key':id,'X-Grant':grant,'X-Scope':scope,'X-Public':spki,'X-Signature':sign(body)});
   if(headers["X-Node"]){q.named=digest(hostLabel);q.refresh=now+86400000}
   q.items.shift();q.attempt=0;q.next=0;
  }catch{
   q.attempt=Math.min(9,q.attempt+1);
   q.next=Date.now()+Math.ceil(5000*2**q.attempt*(0.5+Math.random()/2));save('queue',q);throw Error();
  }
  save('queue',q);
 }
 console.log('cycle complete, queued='+q.items.length);
}
module.exports={restore,probe};
if(require.main===module)run('/etc/observatory23').catch(()=>{console.error('Local policy, enrollment, queue or transport unavailable');process.exitCode=1});
