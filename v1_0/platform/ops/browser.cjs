const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{execFileSync}=require('node:child_process');
const [out,audit,issuer,anchor,publicKey,feed]=process.argv.slice(2);
const scope=process.argv[8]||'fleet';
if(!['profile','fleet'].includes(scope))throw Error('Managed scope required');
const url=new URL(feed);
if(url.protocol!=='https:'||url.href!==feed||url.username||url.password||url.search||url.hash||!/^[a-zA-Z0-9:/.\-_]+$/.test(feed))throw Error('Approved HTTPS distribution URL required');
const pub=crypto.createPublicKey(fs.readFileSync(publicKey));
if(pub.asymmetricKeyType!=='rsa'||pub.asymmetricKeyDetails.modulusLength<2048)throw Error('RSA distribution public key required');
const der=pub.export({type:'spki',format:'der'});
const id=crypto.createHash('sha256').update(der).digest('hex').slice(0,32).replace(/./g,x=>String.fromCharCode(97+parseInt(x,16)));
const target=path.resolve(out);fs.mkdirSync(target);
const dir=path.join(target,'extension');
require('../package-sensor.cjs')(dir,audit,issuer,fs.readFileSync(anchor,'utf8').trim(),scope);
const manifest=path.join(dir,'manifest.json'),m=JSON.parse(fs.readFileSync(manifest));
fs.writeFileSync(path.join(target,'managed.template.json'),JSON.stringify({id,Enabled:false,Scope:scope,Authority:fs.readFileSync(anchor,'utf8').trim()},null,2));
m.key=der.toString('base64');m.update_url=feed;
for(const [browser,vendor] of Object.entries({Chrome:'Google\\Chrome',Edge:'Microsoft\\Edge',Brave:'BraveSoftware\\Brave',Firefox:'Mozilla\\Firefox'})){
 let policy;
 if(browser==='Firefox'){
  fs.cpSync(dir,path.join(target,'Chromium'),{recursive:true});
  delete m.key;delete m.update_url;delete m.storage;delete m.incognito;
  m.background={scripts:['worker.js']};m.browser_specific_settings={gecko:{id:'observatory-'+id+'@example.invalid'}};
  m.background.scripts=require('./browser-rules.cjs');
  fs.unlinkSync(path.join(dir,'worker.js'));
  policy={policies:{ExtensionSettings:{[m.browser_specific_settings.gecko.id]:{installation_mode:'force_installed',install_url:feed+'Firefox.xpi'}}}};
  fs.writeFileSync(path.join(target,'policies.json'),JSON.stringify(policy,null,2));
 }else{
  const reg='Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\'+vendor+'\\ExtensionInstallForcelist]\r\n"21901"="'+id+';'+feed+'"\r\n';
  fs.writeFileSync(path.join(target,browser+'.reg'),'\ufeff'+reg,'utf16le');
 }
 fs.writeFileSync(manifest,JSON.stringify(m,null,2));
 execFileSync('tar',['-acf',path.join(target,browser+'.zip'),'-C',dir,'.']);
}
const config=JSON.parse(fs.readFileSync(path.join(target,'managed.template.json')));
if(config.id!==id||config.Enabled!==false||config.Scope!==scope||config.Voucher)throw Error('Unsafe template');
fs.writeFileSync(path.join(target,'readiness.json'),JSON.stringify({id,scope,installable:false,requires:['approved signed package','approved distribution feed','separate per-installation policy','verify applied policy in the browser']},null,2));
console.log('Unsigned candidates only. Chromium ID '+id);
