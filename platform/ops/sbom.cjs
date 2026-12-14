const fs=require('node:fs'),path=require('node:path');
const root=path.resolve(__dirname,'..'),lock=require('../package-lock.json');
const c=Object.entries(lock.packages).slice(1).map(([name,p])=>{
  const pkg=name.split('node_modules/').pop();
  const license=p.license||(['busboy','streamsearch'].includes(pkg)?'MIT':'');
  if(!license||!p.integrity?.startsWith('sha512-')||!p.resolved.startsWith('https://registry.npmjs.org/')||
     p.hasInstallScript&&pkg!=='fsevents')throw Error('Review '+pkg);
  return {type:'library',name:pkg,version:p.version,'bom-ref':name,
    scope:p.dev?'excluded':p.optional?'optional':'required',
    licenses:[{expression:license}],hashes:[{alg:'SHA-512',content:Buffer.from(p.integrity.slice(7),'base64').toString('hex')}]};
});
const out={bomFormat:'CycloneDX',specVersion:'1.5',version:1,metadata:{component:{type:'application',name:lock.name,version:'0.2.4'}},components:[...c,
 {type:'framework',name:'Microsoft.NETCore.App.Runtime.win-x64',version:'8.0.33',licenses:[{expression:'MIT'}]},
 {type:'application',name:'WiX Toolset',version:'3.14.1',scope:'excluded',licenses:[{expression:'MS-RL'}]}]};
fs.writeFileSync(path.join(root,'sbom.cdx.json'),JSON.stringify(out,null,2)+'\n');
console.log(c.length+' lockfile entries checked');
