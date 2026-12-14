// Isolated demonstration. No local inventory, no certificate installation.
process.env.NEXT_TELEMETRY_DISABLED='1';
const fs=require('node:fs'),path=require('node:path'),http=require('node:http'),{once}=require('node:events');
const crypto=require('node:crypto'),os=require('node:os');
const {start}=require('./dist/main'),{Store}=require('./dist/store'),issuer=require('./issuer.cjs');
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'obs-demo-'));
const rand=()=>crypto.randomBytes(32).toString('hex');
async function listen(server){
 server.listen(0,'127.0.0.1');await once(server,'listening');return server.address().port;
}
async function run(){
 const authority=path.join(temp,'issuer'),anchor=issuer.init(authority),viewer=rand();
 let api,ra,ui,web;
 const crl=http.createServer((req,res)=>{
   if(req.url!=='/lab.crl')return res.writeHead(404).end();
   res.writeHead(200,{'Content-Type':'application/pkix-crl'}).end(tls.crl);
 });
 const tls=require('../tests/tls.cjs')(await listen(crl));
 try{
   ra=issuer.listener(authority,tls.server);
   const port=await listen(ra);
   api=await start(new Store(undefined,path.join(temp,'db')),anchor,rand(),viewer,tls.server,0,0);
   const root=path.join(temp,'root.pem');fs.writeFileSync(root,tls.ca);
   const env={...process.env,OBS_AUTHORITY:anchor,OBS_LAB_CA:root,OBS_VOUCHER:issuer.issue(authority,'endpoint'),
    OBS_AUDIT:'https://127.0.0.1:'+api.port,OBS_ISSUER:'https://127.0.0.1:'+port};
   await require('node:util').promisify(require('node:child_process').execFile)('dotnet',
    [path.join(__dirname,'windows/bin/Release/net8.0/Endpoint.dll'),'--synthetic'],{env,windowsHide:true});
   process.env.MANAGEMENT_URL='http://127.0.0.1:'+api.management;
   web=require('next')({dev:false,dir:__dirname});await web.prepare();
   ui=http.createServer(web.getRequestHandler());
   const origin='http://127.0.0.1:'+await listen(ui);
   process.env.__NEXT_PRIVATE_ORIGIN=origin;
   const report=await (await fetch(process.env.MANAGEMENT_URL+'/report',{headers:{authorization:'Bearer '+viewer}})).json();
   if(!report.rows.some(r=>r.service==='cursor'&&r.n===1))throw Error('Missing test record');
   if(!(await fetch(origin)).ok)throw Error('Console unavailable');
   console.log('Synthetic sample stored. Open '+origin+' and select Applications.');
   if(process.argv.includes('--check'))return;
   const keyfile=path.join(temp,'viewer.txt');fs.writeFileSync(keyfile,viewer,{mode:0o600,flag:'wx'});
   console.log('Temporary read-only key file:',keyfile);
   console.log('Press Enter to stop and discard the demo.');
   await new Promise(resolve=>process.stdin.once('data',resolve));process.stdin.pause();
 }finally{
   ui?.close();await web?.close();await api?.close();ra?.close();crl.close();
   fs.rmSync(temp,{recursive:true,force:true});
 }
}
run().then(()=>process.exit(0)).catch(()=>{console.error('Demo failed. Check prerequisites and run the integration suite.');process.exit(1)});
