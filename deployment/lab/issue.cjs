// Run only on VM1 in a trusted, disposable administration session.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {setTimeout:pause}=require('node:timers/promises');
const [host,n,base]=process.argv.slice(2);
require('./endpoint.cjs')(host);
if(!/^(?:[1-9]|1[0-6])$/.test(n)||!base) throw Error('Expected endpoint, 1..16 slots, new folder');
const root=path.resolve(base), client=path.join(root,'client'), ext=path.join(client,'sensor');
process.umask(0o077);
fs.mkdirSync(root);
for(const d of ['client','private','exchange'])fs.mkdirSync(path.join(root,d));
const issuer=require('./runtime/provision.cjs')();
const pin=crypto.generateKeyPairSync('rsa',{modulusLength:2048}).publicKey.export({format:'der',type:'spki'});
const id=crypto.createHash('sha256').update(pin).digest('hex').slice(0,32).replace(/./g,x=>String.fromCharCode(97+parseInt(x,16)));
fs.cpSync(path.join(__dirname,'runtime/sensor'),ext,{recursive:true});
const manifest=require('./runtime/sensor/manifest.json');
const origin='https://'+host;
manifest.key=pin.toString('base64');
manifest.host_permissions=[origin+'/*'];
manifest.content_scripts[0].matches=[origin+'/fixture/'];
manifest.content_security_policy.extension_pages="script-src 'self'; object-src 'none'; connect-src "+origin;
fs.writeFileSync(path.join(ext,'manifest.json'),JSON.stringify(manifest,null,2));
fs.writeFileSync(path.join(ext,'registry.js'),'const services=Object.freeze('+JSON.stringify({[origin]:'chatgpt'})+');\nconst adapters=new Map();\n');
const transport=path.join(ext,'transport.js'), source=fs.readFileSync(transport,'utf8');
if(source.split('https://127.0.0.1:9443/events').length!==2)throw Error('Transport template changed');
fs.writeFileSync(transport,source.replace('https://127.0.0.1:9443/events',origin+'/events'));
fs.writeFileSync(path.join(ext,'station.html'),'<!doctype html><title>Lab enrollment</title>Disposable installation only');
for(const f of ['station.ps1','station.cjs','profile.cjs','endpoint.cjs','endpoint.ps1','diagnose.ps1','remove.ps1','runtime/enroll.cjs'])
 fs.copyFileSync(path.join(__dirname,f),path.join(client,path.basename(f)));
fs.writeFileSync(path.join(client,'deployment.json'),JSON.stringify({host,id,policy:issuer.policy}));
function put(file,data){
 fs.writeFileSync(file+'.part',JSON.stringify(data),{flag:'wx'});
 fs.renameSync(file+'.part',file);
}
async function slot(i){
 const file=kind=>path.join(root,'exchange',i+'-'+kind+'.json');
 const channel={
  async prove(challenge){
   put(file('challenge'),{challenge,id});
   for(let j=0;j<3600;j++){
    if(fs.existsSync(file('proof'))){
     const info=fs.lstatSync(file('proof'));
     if(!info.isFile()||info.size>2048)throw Error('Invalid proof file');
     const proof=JSON.parse(fs.readFileSync(file('proof'),'utf8'));
     if(!Array.isArray(proof.spki)||proof.spki.length!==91||!Array.isArray(proof.signature)||proof.signature.length!==64)
       throw Error('Bad proof');
     return proof;
    }
    await pause(1000);
   }
   throw Error('Expired batch');
  },
  async install(grant){put(file('grant'),grant)}
 };
 await issuer.provision(channel);
 console.log('Verified slot',i);
}
console.log('Transfer client/ and challenge files only. Waiting up to one hour.');
Promise.all(Array.from({length:Number(n)},(_,i)=>slot(i+1))).then(()=>{
 if(issuer.keys.size!==Number(n))throw Error('Duplicate installation');
 put(path.join(root,'private/trust.json'),issuer.trust());
 fs.writeFileSync(path.join(root,'private/inventory.json'),issuer.snapshot(),{flag:'wx'});
 console.log('Batch complete. Deploy private/ to the receiver locally.');
}).catch(()=>{console.error('Batch failed. Discard all outputs and repeat with clean profiles.');process.exit(1)});
