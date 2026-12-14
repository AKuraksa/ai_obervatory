const fs=require('node:fs'),path=require('node:path');
const check=require('../deployment/lab/endpoint.cjs');
function origin(s){
  const u=new URL(s);
  if(u.protocol!=='https:'||u.origin!==s)throw Error('Use an exact HTTPS origin');
  if(u.hostname!=='127.0.0.1')check(u.hostname);
  return s;
}
function build(target,audit,issuer,anchor,scope,voucher='',fixture=false){
  origin(audit);origin(issuer);
  require('./protocol.cjs').key(anchor);
  if(audit===issuer||!['local','fleet','profile'].includes(scope))throw Error('Separate authorities required');
  if(scope==='local'?!/^[a-f0-9]{64}$/.test(voucher):voucher!=='')throw Error('Invalid ticket configuration');
  fs.cpSync(path.join(__dirname,'../sensor'),target,{recursive:true,force:false,errorOnExist:true});
  const read=f=>fs.readFileSync(path.join(target,f),'utf8');
  const write=(f,v)=>fs.writeFileSync(path.join(target,f),v);
  const replace=(f,a,b)=>{if(read(f).split(a).length!==2)throw Error('Template changed');write(f,read(f).replace(a,b))};
  const m=JSON.parse(read('manifest.json'));
  m.version='0.2.4';m.name='AI Observatory • '+(fixture?'synthetic fixture':'managed sensor');
  m.description='Reports supported AI visits, clicks, coarse file categories and permission states to your organization.';
  m.host_permissions=[audit,issuer].map(s=>new URL(s).protocol+'//'+new URL(s).hostname+'/*').filter((s,i,a)=>a.indexOf(s)===i);
  m.content_security_policy.extension_pages="script-src 'self'; object-src 'none'; connect-src "+audit+' '+issuer;
  require('./ops/browser-rules.cjs')(m,read,write,replace,fixture);
  if(fixture){
    m.content_scripts[0].matches=['https://'+new URL(audit).hostname+'/fixture/'];
    write('registry.js','const services=Object.freeze('+JSON.stringify({[audit]:'chatgpt'})+');const adapters=new Map();');
  }
  write('manifest.json',JSON.stringify(m,null,2));
  const policy=JSON.parse(read('policy.json'));policy.properties.Voucher={type:'string'};
  write('policy.json',JSON.stringify(policy));
  write('deployment.js',Object.entries({issuerAnchor:anchor,issuerOrigin:issuer,localAuthority:scope==='local'?anchor:'',installScope:scope,localTicket:voucher})
    .map(([k,v])=>'const '+k+'='+JSON.stringify(v)+';').join('\n'));
  replace('identity.js',"'ApprovedKey'","'ApprovedKey','Voucher'");
  replace('identity.js','if (local && !localAuthority)',"if (!local && (policy.Authority!==issuerAnchor || policy.Scope!==installScope)) return;\n  if (local && !localAuthority)");
  replace('identity.js','return {id,key:pair.privateKey}',"return {id,key:pair.privateKey,scope,grant:pair.grant,spki:btoa(String.fromCharCode(...new Uint8Array(spki)))}");
  replace('transport.js','https://127.0.0.1:9443',audit);
  replace('transport.js',"'X-Key':auth.id","'X-Key':auth.id,'X-Scope':auth.scope,'X-Public':auth.spki,'X-Grant':auth.grant");
  write('register.js',fs.readFileSync(path.join(__dirname,'register.js'),'utf8'));
  write('worker.js',read('worker.js')+"\nimportScripts('register.js');\n");
}
module.exports=build;
if(require.main===module){
 const [target,audit,issuer,anchor,scope,ticket]=process.argv.slice(2);
 build(target,audit,issuer,fs.readFileSync(anchor,'utf8').trim(),scope,ticket?fs.readFileSync(ticket,'utf8').trim():'',process.env.FIXTURE_ONLY==='1');
}
