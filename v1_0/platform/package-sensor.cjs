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
  fs.mkdirSync(target,{mode:0o700});
  const read=f=>fs.readFileSync(path.join(__dirname,'../sensor',f),'utf8');
  const write=(f,v)=>fs.writeFileSync(path.join(target,f),v,{mode:0o600});
  write('contract.js',read('contract.js'));
  for(const name of ['browser23.js','contract23.js','register.js','outbox.js'])
    write(name,fs.readFileSync(path.join(__dirname,name)));
  for(const name of ['adapters.js','observe.js','messages.js','identity.js','transport.js','diagnostics.js','status.js','status.html'])
    write(name,fs.readFileSync(path.join(__dirname,'browser',name)));
  const imports=require('./ops/browser-rules.cjs');
  write('worker.js','importScripts('+imports.map(x=>JSON.stringify(x)).join(',')+');');
  const m=JSON.parse(read('manifest.json'));
  m.version='0.2.5';m.name='AI Observatory • '+(fixture?'synthetic fixture':'managed sensor');
  m.description='Reports supported AI visits, clicks, coarse file categories and permission states to your organization.';
  m.host_permissions=[audit,issuer].map(s=>new URL(s).protocol+'//'+new URL(s).hostname+'/*').filter((s,i,a)=>a.indexOf(s)===i);
  m.content_security_policy.extension_pages="script-src 'self'; object-src 'none'; connect-src "+audit+' '+issuer;
  const {origins}=require('./registry.cjs');
  m.permissions.push('alarms');
  m.action={default_popup:'status.html'};
  m.content_scripts[0].matches=Object.keys(origins).map(o=>o+'/*');
  m.content_scripts[0].js=['registry.js','adapters.js','browser23.js','observe.js'];
  write('registry.js','const services=Object.freeze('+JSON.stringify(origins)+');const adapters=new Map();');
  if(fixture){
    m.content_scripts[0].matches=['https://'+new URL(audit).hostname+'/fixture/'];
    write('registry.js','const services=Object.freeze('+JSON.stringify({[audit]:'chatgpt'})+');const adapters=new Map();');
  }
  write('manifest.json',JSON.stringify(m,null,2));
  const policy=JSON.parse(read('policy.json'));policy.properties.Voucher={type:'string'};
  write('policy.json',JSON.stringify(policy));
  write('deployment.js',Object.entries({auditOrigin:audit,issuerAnchor:anchor,issuerOrigin:issuer,localAuthority:scope==='local'?anchor:'',installScope:scope,localTicket:voucher})
    .map(([k,v])=>'const '+k+'='+JSON.stringify(v)+';').join('\n'));
}
module.exports=build;
if(require.main===module){
 const [target,audit,issuer,anchor,scope,ticket]=process.argv.slice(2);
 build(target,audit,issuer,fs.readFileSync(anchor,'utf8').trim(),scope,ticket?fs.readFileSync(ticket,'utf8').trim():'',process.env.FIXTURE_ONLY==='1');
}
