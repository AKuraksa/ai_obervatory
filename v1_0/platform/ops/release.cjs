const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{execFileSync}=require('node:child_process');
const root=path.resolve(__dirname,'../..');
process.chdir(root);
const out='platform/dist/packages';
fs.mkdirSync(out,{recursive:true});
const hash=f=>crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const bin='platform/windows/bin/Release/net8.0';
const names=['Endpoint.exe','Endpoint.dll','Endpoint.deps.json','Endpoint.runtimeconfig.json'];
for(const name of names){
 const bytes=fs.readFileSync(bin+'/'+name);
 for(const encoding of ['utf8','utf16le']){
  if(/[A-Z]:[\\/]Users[\\/]|BEGIN [A-Z ]*PRIVATE KEY/i.test(bytes.toString(encoding)))throw Error('Local path or secret in '+name);
 }
}
fs.writeFileSync(out+'/files.json',JSON.stringify(Object.fromEntries(names.map(n=>[n,hash(bin+'/'+n)])),null,2));
const tar=(...args)=>execFileSync('tar',args,{windowsHide:true});
const src='observatory-source.tar.gz',win='observatory-windows.zip';
tar('-czf',out+'/'+src,'LICENSE','AGENTS.md','PRIVACY.md','SECURITY.md','ARCHITECTURE.md','THREAT-MODEL.md','THIRD_PARTY_NOTICES','CHANGELOG.md',
 'docs/PHASE-2.md','docs/PHASE-2-FILES.md','docs/PROJECT-SPECIFICATION.md','docs/adr/0007-modules.md','research/reports/VMWARE-RESULTS.md','research/reports/PHASE-1.2.md','research/reports/TECHNOLOGIES.md',
 ...['PHASE-2.4.1','WINDOWS-2.4.1','BROWSER-2.4.1','PRIVACY-2.4.1','PHASE-2.3.1','REQUIREMENTS-TRACEABILITY','INFRASTRUCTURE-INTEGRATIONS','FLEET-DEPLOYMENT','OPERATIONS','UPSTREAM-RESEARCH','KNOWN-LIMITATIONS','PHASE-2.3','PHASE-2.4-ACCEPTANCE','MONITORING-CAPABILITIES','OBSERVATION-SEMANTICS','PRIVACY-THREAT-MODEL'].map(f=>'docs/'+f+'.md'),
 'docs/PHASE-2.2.md','platform/windows/Evidence.cs','platform/windows/Providers.cs','platform/windows/Sessions.cs',
 ...['queue-check.ps1','queue-check.sh','prepare23.sh','accept23.sh','lab-client.ps1','remove-client.ps1','lab-server.sh','remove-server.sh','verify-client.sh','accept-client.ps1','accept-server.sh'].map(f=>'deployment/lab/'+f),
 'docs/PHASE-2.1.md','docs/adr/0008-deployment.md','install.sh','platform/windows/Service.cs','platform/windows/Diagnose.ps1','platform/windows/Provision.ps1','platform/DEPLOYMENT.md','sensor','tests/tls.cjs','deployment/lab/endpoint.cjs','deployment/lab/lab-lib.sh',
 ...['package.json','package-lock.json','next.config.mjs','tailwind.config.js','tsconfig.json','postcss.config.mjs','Dockerfile','Dockerfile.dockerignore',
 'compose.yaml','app','server','migrations','components','test','ops','windows/Publisher.ps1','windows/Fleet.ps1','windows/Endpoint.csproj','windows/Program.cs','windows/NuGet.Config','windows/Install.ps1','windows/Remove.ps1','windows/Authorize.ps1',
 'browser','registry.cjs','contract23.js','outbox.js','browser23.js','channels.cjs','unix.cjs','demo.cjs','protocol.cjs','issuer.cjs','package-sensor.cjs','register.js','openapi.yaml','sbom.cdx.json','README.md','.gitignore','.gitattributes'].map(n=>'platform/'+n));
tar('-acf',out+'/'+win,'LICENSE','PRIVACY.md','THIRD_PARTY_NOTICES','-C',path.resolve(bin),...names,
 '-C',path.resolve('platform/windows'),'Install.ps1','Remove.ps1','Authorize.ps1','-C',path.resolve(out),'files.json');
for(const n of [src,win]){
 const entries=execFileSync('tar',['-tf',out+'/'+n],{encoding:'utf8'}).split(/\r?\n/);
 if(n===src)for(const required of ['platform/demo.cjs','tests/tls.cjs','platform/windows/Endpoint.csproj','platform/package-lock.json','platform/server/main.ts']){
   if(!entries.includes(required))throw Error('Missing '+required);
 }
 if(entries.some(p=>/\.pem$|\.key$|\.ticket$|\.env|node_modules|\.next\/|\.pdb$|\.sqlite|^\/|\.\./.test(p)))throw Error('Unexpected artifact');
}
fs.writeFileSync(out+'/SHA256SUMS',[src,win,'files.json'].map(n=>hash(out+'/'+n)+'  '+n+'\n').join(''));
