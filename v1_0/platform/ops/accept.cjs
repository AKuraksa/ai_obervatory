// Explicit operator entry points, no arbitrary command arguments or raw log capture.
const fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const root=path.resolve(__dirname,'../..'),node=process.execPath;
const run=(id,description,requires,cmd,expected,gate='')=>({id,description,requires,cmd,expected,gate});
const sh=(mode,...args)=>['bash','deployment/lab/accept23.sh',mode,...args];
const cases=[
 run('W02','Sampling phase simulation','Node',[node,'platform/test/sampling.cjs'],'Compare short lifetimes without OS activity'),
 run('I02','Approved source normalization','Python 3',[process.platform==='win32'?'python':'python3','-B','platform/ops/test_pihole.py','handoff'],'Reject paths and unrelated domains','infrastructure'),
 run('F01','Hostname integrity and privacy','Built platform',[node,'--test','platform/test/fleet.test.cjs'],'Replay and viewer isolation'),
 run('B01','Chromium restart','Playwright, OpenSSL and synthetic loopback',[node,'platform/test/mv3.cjs'],'Same queued UUIDs after restart','browser'),
 run('B02','File lifecycle, permissions, packaging and module projection','Node and tar',[node,'--test','platform/test/modules.test.cjs','platform/test/browser25.test.cjs'],'No invalid evidence'),
 run('D01','Suppression and readiness','Built platform',[node,'--test','platform/test/privacy.test.cjs','platform/test/hardening.test.cjs'],'Sparse data hidden and failed schema rejected'),
 run('I01','Resolver SQLite fixture','Python 3 with sqlite3',[process.platform==='win32'?'python':'python3','-B','platform/ops/test_pihole.py','resolver'],'Exact indicators only'),
 run('S01','Signed path and rejection','Built platform, OpenSSL',[node,'--test','platform/test/path.test.cjs'],'Replay, tampering and revocation tests','security'),
 run('S02','VM server','Installed root-owned lab',sh('server'),'Healthy services and catalog','server'),
 run('W04','Windows lifecycle','Elevated x64 PowerShell on disposable guest',['powershell.exe','-NoProfile','-File','deployment/lab/accept-client.ps1','-RestartTest'],'Ten restarts and immediate collection','windows'),
 run('L01','Linux timer','Dedicated guest root',sh('linux'),'Active timer and local grant','linux'),
 run('A02','Restore comparison','Quiescent lab and scratch DB approval',sh('backup'),'Restore equals source','backup'),
 run('P01','500 simulated identities','Built platform, loopback and OpenSSL',[node,'platform/test/load.cjs'],'500 keys and no double count','performance'),
 run('P02','PostgreSQL','Empty disposable DB URL',sh('postgres','--empty-disposable-target'),'Real database benchmark','postgres'),
 run('R01','Release integrity','Local dist and tar',[node,'platform/test/release.cjs','a26db7342c6b3d55540a4271f88d81ab2649ae2781ab49367ff7e3cb5a2edcdf'],'Pinned identity and signature'),
 run('R02','Windows retirement check','After approved manual removal',['powershell.exe','-NoProfile','-Command',"if((Get-Service AIObservatory -ErrorAction SilentlyContinue) -or (Test-Path HKLM:\\SOFTWARE\\AIObservatory)){exit 1}"],'Service and policy absent','retirement')
];
const args=process.argv.slice(2);
const switches=new Set(['--fixtures',...cases.filter(c=>c.gate).map(c=>'--'+c.gate)]);
if(!args.some(a=>switches.has(a))||args.some(a=>a!=='--operator-approved'&&!switches.has(a))){
 console.error('Select one or more of '+[...switches].join(', '));
 process.exit(2);
}
function metrics(stdout){
 const line=stdout.split(/\r?\n/).find(x=>x.startsWith('OBS_LOAD '));
 try{
  const v=JSON.parse(line.slice(9));
  const values=[v.keys,v.accepted,v.duplicates,v.rejected,v.elapsed,v.eps,...v.latency,v.cpu.user,v.cpu.system,v.rss,v.growth];
  if(values.length!==13||!values.every(Number.isFinite))return;
  return [v.keys+' keys',v.accepted+' accepted',v.duplicates+' repeats',v.rejected+' rejected',v.elapsed+' ms',v.eps.toFixed(2)+'/s','p50/95/99 ms '+v.latency.join('/'),'CPU user/system us '+v.cpu.user+'/'+v.cpu.system,'RSS bytes '+v.rss,'growth bytes '+v.growth].join(', ');
 }catch{return}
}
const folder=fs.mkdtempSync(path.resolve('acceptance-'));
const rows=cases.map(({id,description,requires,cmd,expected,gate})=>{
 const row={id,description,requires,expected,status:'NOT TESTED',actual:'Not selected',durationMs:0,evidence:'None'};
 if(!(gate?args.includes('--'+gate):args.includes('--fixtures')))return row;
 if(gate&&!args.includes('--operator-approved'))return {...row,status:'BLOCKED',actual:'Approval required'};
 if(id==='P01'&&process.env.EMPTY_TEST_DATABASE_URL)return {...row,status:'BLOCKED',actual:'Unset database environment for PGlite'};
 const t=Date.now();
 const r=spawnSync(cmd[0],cmd.slice(1),{cwd:root,windowsHide:true,timeout:300000,encoding:'utf8',maxBuffer:1048576});
 if(['P01','P02'].includes(id)&&r.status===0){
  const summary=metrics(r.stdout);
  return {...row,durationMs:Date.now()-t,status:summary?'PASS':'FAIL',actual:summary||'Missing numeric evidence',evidence:id==='P01'?'PGlite loopback':'PostgreSQL guest'};
 }
 return {...row,durationMs:Date.now()-t,status:r.error?'BLOCKED':r.status===0?'PASS':'FAIL',actual:r.error?'Runner unavailable or timed out':'Exit '+r.status,evidence:cmd.slice(1).join(' ').replaceAll('|','/')};
});
fs.writeFileSync(path.join(folder,'result.json'),JSON.stringify(rows,null,2));
const fields=Object.keys(rows[0]);
fs.writeFileSync(path.join(folder,'result.md'),'# Guest evidence\n\n'+fields.join(' | ')+'\n'+fields.map(()=>'---').join(' | ')+'\n'+rows.map(r=>Object.values(r).join(' | ')).join('\n'));
for(const row of rows)console.log(row.id,row.status,row.durationMs);
if(rows.some(r=>['FAIL','BLOCKED'].includes(r.status)))process.exitCode=1;
