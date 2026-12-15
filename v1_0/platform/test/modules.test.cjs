const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const {metadata,batch}=require('../browser23'),{normalize}=require('../protocol.cjs');
const {identify,network,provider,envelope}=require('../channels.cjs'),{restore}=require('../unix.cjs');
const {entries,origins}=require('../registry.cjs');
test('boundaries, cancellation, drop, retry projection and forbidden data',()=>{
 const sizes=[0,102399,102400,1048575,1048576,10485759,10485760,104857599,104857600,-1];
 assert.deepEqual(sizes.map(size=>metadata({size}).size),['lt100k','lt100k','lt1m','lt1m','lt10m','lt10m','lt100m','lt100m','ge100m','unknown']);
 const list=['application/pdf','text/csv','image/png','audio/ogg','video/mp4','application/zip','text/x-python','application/json','text/plain','application/vnd.ms-powerpoint','','application/private'].map(type=>({type,size:200,get name(){throw Error()},text(){throw Error()}}));
 assert.deepEqual(batch(list,'drop').map(x=>x.type),['pdf','spreadsheet','image','audio','video','archive','source','structured','document','presentation','unknown','other']);
 assert.equal(batch([],'picker').length,0);
 assert.equal(batch([...list,...list],'picker').length,16);
 for(const source of ['picker','drop','adapter_submit'])for(const x of batch(list,source)){
  const e=envelope({...x,service:'chatgpt'});
  assert(normalize(e,'fleet'));assert(!normalize(e,'linux'));
  for(const state of ['confirmed','failed'])assert(!normalize({...e,state},'fleet'));
  for(const k of ['name','path','user','prompt','args','ip','mac','response','hash','clipboard','url','exactSize','__proto__'])assert(!normalize({...e,[k]:'secret'},'fleet'));
  for(const delta of [{service:'fake'},{registry:3},{confidence:'high'},{size:42},{type:'filename'},{outcome:'confirmed'}])assert(!normalize({...e,...delta},'fleet'));
 }
});
test('dedicated infrastructure scopes and local recovery',()=>{
 for(const bad of ['google.com','chatgpt.com.evil','www.google.com','https://chatgpt.com','chatgpt.com/secret','127.0.0.1'])assert(!network(bad));
 const event=envelope(network('chatgpt.com'));
 assert(normalize(event,'network'));assert(!normalize(event,'fleet'));
 const now=Date.now(),q={owner:'sensor',next:0,attempt:1,items:[{event,at:now}]};
 assert.equal(restore(JSON.parse(JSON.stringify(q)),'sensor','network',now).items[0].event.id,event.id);
 assert.throws(()=>restore(q,'other','network',now));
 assert.throws(()=>restore({...q,items:Array(257)},'sensor','network',now));
 assert.equal(restore(q,'sensor','network',now+86400000).items.length,0);
 assert(provider({provider:'openai',requests:2}));
 for(const x of [{provider:'openai',requests:1,user:'secret'},{provider:'anthropic',requests:-1},null])assert(!provider(x));
 for(const item of entries.filter(x=>x.pkg||x.extension)){
  const [publisher,name]=item.extension?.split('.')||[null,item.pkg];
  const signal=identify(item.id,{publisher,name,version:'1.0.0'});
  for(const scope of ['linux','darwin'])assert(normalize(envelope(signal),scope));
  for(const name of ['node','python','copilot.fake'])assert(!identify(item.id,{name,publisher,version:'1.0.0'}));
 }
 assert(normalize(envelope({kind:'installed',service:'ollama',source:'binary',confidence:'inferred'}),'linux'));
});
test('six packaged adapters, structural drift, permission failure and duplicate dispatch',async t=>{
 const tmp=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'obs23-'));
 const dir=path.join(tmp,'extension');
 t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
 const anchor=require('node:crypto').generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({format:'der',type:'spki'}).toString('base64');
 require('../package-sensor.cjs')(dir,'https://10.22.1.1:9443','https://10.22.1.1:9444',anchor,'fleet');
 const script=JSON.parse(fs.readFileSync(path.join(dir,'manifest.json'))).content_scripts[0];
 assert.deepEqual(script.matches,Object.keys(origins).map(o=>o+'/*'));
 for(const [origin,service] of Object.entries(origins)){
  let ok=true;const out=[],handlers={},win={navigation:{addEventListener:(k,f)=>handlers[k]=f}};
  const editor={},button={};
  const form={contains:()=>true,querySelector:q=>ok?(q.startsWith('button')?button:editor):null};
  class Element{closest(s){return s==='form'?form:s.startsWith('button')&&!s.includes('Remove')&&!s.includes('remove')?button:null}matches(){return true}}
  const ctx=vm.createContext({window:win,top:win,location:{origin},AbortController,Element,
   chrome:{extension:{},storage:{onChanged:{addListener(){}}},runtime:{id:'fixture',sendMessage:async e=>e.authorize||out.push(e)}},
   document:{visibilityState:'visible',querySelectorAll:()=>[form],removeEventListener(){},addEventListener:(k,f)=>handlers[k]=f},
   navigator:{permissions:{query:async({name})=>({state:({camera:'denied',microphone:'granted',notifications:'prompt'})[name]})}}});
  for(const f of script.js)await vm.runInContext(fs.readFileSync(path.join(dir,f),'utf8'),ctx);
  await new Promise(r=>setImmediate(r));
  const target=new Element(),click={type:'click',target,isTrusted:true};
  handlers.click(click);handlers.click(click);handlers.click({...click,isTrusted:false});
  target.files=[];handlers.change({...click,type:'change'});
  target.files=[{type:'application/pdf',size:10}];
  for(let i=0;i<2;i++)handlers.change({...click,type:'change'});
  target.files=[];handlers.change({...click,type:'change'});
  assert.equal(out.filter(e=>e.state==='removed').length,1);
  target.files=[{type:'text/plain',size:1}];
  handlers.change({...click,type:'change'});
  handlers.currententrychange();
  target.files=[];handlers.change({...click,type:'change'});
  assert.equal(out.filter(e=>e.state==='removed').length,1);
  ok=false;handlers.click({...click});
  assert.equal(out.filter(e=>e.kind==='interaction').length,1);
  assert.equal(out.filter(e=>e.kind==='file').length,5);
  assert.equal(out.filter(e=>e.kind==='permission').length,6);
  for(const e of out.filter(x=>!x.diagnostic))assert(normalize(envelope({...e,service}),'fleet'));
 }
});

test('private lab package and managed stable Chromium ID',t=>{
 const tmp=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'obs23-'));
 t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
 const crypto=require('node:crypto'),exec=require('node:child_process').execFileSync;
 const file=(n,data)=>{const f=path.join(tmp,n);fs.writeFileSync(f,data);return f};
 const anchor=file('anchor',require('../issuer.cjs').init(path.join(tmp,'issuer')));
 const ticket=file('ticket',crypto.randomBytes(32).toString('hex'));
 const pub=file('pub',crypto.generateKeyPairSync('rsa',{modulusLength:2048}).publicKey.export({format:'pem',type:'spki'}));
 const dir=path.join(tmp,'lab'),out=path.join(tmp,'org');
 exec(process.execPath,[path.join(__dirname,'../ops/lab-browser.cjs'),dir,'10.20.30.40',anchor,ticket,pub]);
 exec(process.execPath,[path.join(__dirname,'../ops/browser.cjs'),out,'https://10.20.30.40:9443','https://10.20.30.40:9444',anchor,pub,'https://distribution.example.invalid/update.xml']);
 const lab=require(path.join(dir,'manifest.json')),managed=require(path.join(out,'Chromium/manifest.json'));
 assert.deepEqual(lab.content_scripts[0].matches,['https://10.20.30.40/fixture/']);
 assert.equal(lab.key,managed.key);assert.equal(managed.content_scripts[0].matches.length,6);
 assert(!fs.readFileSync(path.join(out,'Chromium/deployment.js'),'utf8').includes(fs.readFileSync(ticket,'utf8')));
 assert.equal(require(path.join(out,'managed.template.json')).Enabled,false);
});

test('Windows mirrors the registry for reviewed local identifiers',()=>{
 const source=fs.readFileSync(path.join(__dirname,'../windows/Evidence.cs'),'utf8').toLowerCase();
 for(const x of entries.filter(x=>x.os?.includes('windows'))){
  assert(source.includes('"'+(x.pkg||x.extension||x.product).toLowerCase()+'"'));
  assert(source.includes('"'+x.id+'"'));
 }
});

test('I04 explicit generation delta, reset and infrastructure vocabulary',()=>{
 const {inference}=require('../channels.cjs');
 const value='llamacpp:tokens_predicted_total 7';
 for(const previous of [undefined,7,9])assert(!inference(value,previous).signal);
 assert.throws(()=>inference(value+' user',0));
 assert(normalize(envelope(inference(value,6).signal),'linux'));
 for(const source of ['pihole','opnsense','wazuh'])assert(normalize(envelope({...network('chatgpt.com'),source}),'network'));
 assert(!normalize(envelope({...network('chatgpt.com'),source:'raw'}),'network'));
});
