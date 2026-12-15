// Private mapping for independent MDM targeting, never a public catalog artifact.
const fs=require('node:fs'),path=require('node:path');
const [candidate,vendor,ticket,destination,approved]=process.argv.slice(2);
const read=file=>fs.readFileSync(file,'utf8').trim();
const template=JSON.parse(read(path.join(candidate,'managed.template.json')));
const {Scope,Authority,id}=template;
const Voucher=read(ticket);
if(!['Chrome','Edge'].includes(vendor)||!['fleet','profile'].includes(Scope)||template.Enabled!==false||
 !/^[a-p]{32}$/.test(id)||!/^[a-f0-9]{64}$/.test(Voucher))throw Error('Invalid private inputs');
require('../protocol.cjs').key(Authority);
const policy={Scope,Authority,Voucher,Enabled:false};
if(Scope==='profile'){
 if(!approved||!/^[a-f0-9]{64}$/.test(read(approved)))throw Error('Independent profile approval required');
 policy.ApprovedKey=read(approved);
}else if(approved)throw Error('Unexpected profile input');
const dir=fs.realpathSync(candidate);
const parent=fs.realpathSync(path.dirname(destination));
if(parent===dir||!path.relative(dir,parent).startsWith('..'+path.sep)&&path.relative(dir,parent)!=='..')
 throw Error('Use an independent protected destination outside the candidate');
const key='HKLM\\Software\\Policies\\'+(vendor==='Chrome'?'Google\\Chrome':'Microsoft\\Edge')+'\\3rdparty\\extensions\\'+id+'\\policy';
fs.writeFileSync(destination,JSON.stringify({key,policy},null,2),{flag:'wx',mode:0o600});
console.log('Private mapping generated disabled. Verify target, signing ID, scope and applied policy before activation.');
