// Files are private deployment inputs. Only the trusted deployment system receives this directory.
const fs=require('node:fs'),path=require('node:path'),{issue}=require('../issuer.cjs');
const [authority,scope,count,dir]=process.argv.slice(2);
if(!['endpoint','fleet','local','linux','darwin','network'].includes(scope)||!/^([1-9][0-9]{0,3}|10000)$/.test(count))throw Error('Expected authority, scope, batch size and new protected directory');
fs.mkdirSync(dir,{mode:0o700});
for(let i=1;i<=Number(count);i++)fs.writeFileSync(path.join(dir,i+'.ticket'),issue(authority,scope),{flag:'wx',mode:0o600});
