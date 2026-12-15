// Private per-installation output. Never publish or reuse an eligibility ticket.
const fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path');
process.umask(0o077);
const [out,host,anchor,ticket,pub]=process.argv.slice(2);
require('../../deployment/lab/endpoint.cjs')(host);
const k=crypto.createPublicKey(fs.readFileSync(pub));
if(k.asymmetricKeyType!=='rsa'||k.asymmetricKeyDetails.modulusLength<2048)throw Error('RSA public key required');
if(fs.existsSync(out))throw Error('Use a new private destination');
require('../package-sensor.cjs')(out,'https://'+host+':9443','https://'+host+':9444',fs.readFileSync(anchor,'utf8').trim(),'local',fs.readFileSync(ticket,'utf8').trim(),true);
const file=path.join(out,'manifest.json'),m=JSON.parse(fs.readFileSync(file));
m.key=k.export({format:'der',type:'spki'}).toString('base64');
fs.writeFileSync(file,JSON.stringify(m,null,2));
console.log('Private fixture build ready. Restrict access and delete after retirement.');
