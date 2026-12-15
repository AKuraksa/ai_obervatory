const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm');
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),os=require('node:os');
const src=f=>fs.readFileSync(path.join(__dirname,'../browser',f),'utf8');
test('composer outside form, replacement, drop, retry, overflow and navigation',async()=>{
 const events=[],hooks={};
 let changePolicy;
 const win={navigation:{addEventListener:(k,f)=>hooks[k]=f}};
 let editor={},layout=true;
 const send={},root={querySelector:s=>layout?(s.startsWith('button')?send:editor):null,contains:x=>x.attached};
 class Element{
  attached=true;
  matches(){return true}
  closest(s){
   if(s==='form'||s.startsWith('[disabled'))return null;
   if(s.includes('composer'))return root;
   if(s.includes('remove-attachment'))return this.remove?this:null;
   return send;
  }
 }
 const ctx=vm.createContext({window:win,top:win,location:{origin:'https://chatgpt.com'},Element,AbortController,
  services:{'https://chatgpt.com':'chatgpt'},adapters:new Map(),navigator:{permissions:{query:async()=>({state:'prompt'})}},
  chrome:{extension:{},storage:{onChanged:{addListener:f=>changePolicy=f}},runtime:{id:'fixture',sendMessage:async e=>e.authorize||events.push(e)}},
  document:{querySelectorAll:()=>[root],addEventListener:(k,f)=>hooks[k]=f,removeEventListener(){},visibilityState:'visible'}});
 for(const script of ['adapters.js','../browser23.js','observe.js'])await vm.runInContext(src(script),ctx);
 const target=new Element(),file={size:15,type:'application/pdf',get name(){throw Error('forbidden')}};
 function fire(type,extra={}){hooks[type]({type,isTrusted:true,target,...extra})}
 function select(files=[file]){target.files=files;fire('change');Object.defineProperty(target,'files',{configurable:true,set(v){Object.defineProperty(this,'files',{value:v,configurable:true})},get(){throw Error('stale reread')}})}
 const count=s=>events.filter(e=>e.state===s).length;
 select();select();assert.equal(count('replaced'),1);
 fire('click');fire('click');assert.equal(count('attempted'),1);
 select();fire('click');assert.equal(count('attempted'),2);
 select();select([]);fire('click');assert.equal(count('removed'),1);
 fire('drop',{dataTransfer:{files:[file]}});fire('click');assert.equal(count('attempted'),3);
 select();hooks.currententrychange();fire('click');
 select();editor={};fire('click');
 select();target.attached=false;fire('click');target.attached=true;
 select();target.remove=true;fire('click');target.remove=false;fire('click');
 assert.equal(count('attempted'),3);
 select(Array(19).fill(file));assert.equal(events.filter(x=>x.diagnostic==='overflow17to32').length,1);
 fire('reset');layout=false;fire('click');
 assert.equal(events.filter(x=>x.kind==='coverage').length,1);
 assert(!events.some(x=>x.diagnostic==='observer'));
 changePolicy({},'managed');const n=events.length;layout=true;fire('click');assert.equal(events.length,n);
});
test('policy modes, disabled state, wrong issuer and profile binding',async()=>{
 let policy={},disabled=false;
 const ctx=vm.createContext({chrome:{storage:{managed:{get:async()=>policy},local:{get:async()=>({disabled})}}},installScope:'fleet',issuerAnchor:'test',localAuthority:''});
 vm.runInContext(src('identity.js'),ctx);
 assert(!await ctx.authorizedPolicy());
 policy={Enabled:true,Authority:'test',Scope:'fleet'};assert(await ctx.authorizedPolicy());
 for(const wrong of [{Enabled:false},{Authority:'wrong'},{Scope:'local'},{Rule:'custom'},{ApprovedKey:'a'.repeat(64)}]){
  const old=policy;policy={...old,...wrong};assert(!await ctx.authorizedPolicy());policy=old;
 }
 ctx.installScope='profile';policy.Scope='profile';assert(!await ctx.authorizedPolicy());
 policy.ApprovedKey='a'.repeat(64);assert(await ctx.authorizedPolicy());
 ctx.installScope='local';ctx.localAuthority='test';assert(!await ctx.authorizedPolicy());
 policy={};assert(await ctx.authorizedPolicy());disabled=true;assert(!await ctx.authorizedPolicy());
});
test('organization packages use exact sources and isolated private policy',t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'obs25-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=(name,text)=>{const f=path.join(dir,name);fs.writeFileSync(f,text);return f};
 const anchor=file('anchor',require('../issuer.cjs').init(path.join(dir,'authority')));
 const pub=file('public',crypto.generateKeyPairSync('rsa',{modulusLength:2048}).publicKey.export({format:'pem',type:'spki'}));
 const candidate=path.join(dir,'org'),voucher=crypto.randomBytes(32).toString('hex'),ticket=file('ticket',voucher);
 const run=(name,...args)=>require('node:child_process').execFileSync(process.execPath,[path.join(__dirname,'../ops/'+name+'.cjs'),...args],{stdio:'pipe'});
 run('browser',candidate,'https://10.12.0.1:9443','https://10.12.0.1:9444',anchor,pub,'https://distribution.example.invalid/update.xml');
 for(const name of ['identity.js','observe.js','transport.js','messages.js','adapters.js'])
  assert.equal(fs.readFileSync(path.join(candidate,'Chromium',name),'utf8'),src(name));
 for(const vendor of ['Chrome','Edge']){
  const dest=path.join(dir,vendor);
  run('browser-policy',candidate,vendor,ticket,dest);
  const result=JSON.parse(fs.readFileSync(dest));
  assert.equal(result.policy.Enabled,false);assert.equal(result.policy.Voucher,voucher);
  assert.throws(()=>run('browser-policy',candidate,vendor,ticket,dest));
 }
 assert.throws(()=>run('browser-policy',candidate,'Chrome',ticket,path.join(candidate,'private')));
});
