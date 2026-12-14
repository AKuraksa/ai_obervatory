// Run on a separate enrollment host. Never mount its directory on the receiver.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {digest,key,verify}=require('./protocol.cjs');
const file=(dir,n)=>path.join(dir,n);
function init(dir){
  fs.mkdirSync(dir,{mode:0o700});
  const k=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  fs.writeFileSync(file(dir,'signer.pem'),k.privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600,flag:'wx'});
  const anchor=k.publicKey.export({format:'der',type:'spki'}).toString('base64');
  fs.writeFileSync(file(dir,'anchor'),anchor);
  return anchor;
}
function issue(dir,scope){
  if(!['local','fleet','profile','endpoint','linux','darwin','network'].includes(scope))throw Error('scope');
  const token=crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(file(dir,digest(token)),JSON.stringify({scope,expires:Date.now()+3600000}),{mode:0o600,flag:'wx'});
  return token;
}
function redeem(dir,{token,spki,proof}){
  if(typeof token!=='string'||!/^[0-9a-f]{64}$/.test(token))throw Error();
  const ticket=file(dir,digest(token)),{scope,expires}=JSON.parse(fs.readFileSync(ticket,'utf8'));
  if(expires<Date.now()||!verify(key(spki),'obs-proof-v1|'+token,proof))throw Error();
  const id=digest(Buffer.from(spki,'base64'));
  try{fs.writeFileSync(ticket+'.used',id,{flag:'wx',mode:0o600})}
  catch{if(fs.readFileSync(ticket+'.used','utf8')!==id)throw Error()}
  const grant=crypto.sign('sha256',Buffer.from('obs-enroll-v1|'+scope+'|'+id),
    {key:fs.readFileSync(file(dir,'signer.pem')),dsaEncoding:'ieee-p1363'}).toString('base64');
  return {id,scope,grant};
}
function listener(dir,tls){
  let since=0,count=0;
  return require('node:https').createServer({...tls,requestTimeout:6000,maxHeaderSize:4096},(req,res)=>{
    if(req.url==='/health'&&req.method==='GET'){
      res.writeHead(fs.existsSync(file(dir,'signer.pem'))?204:503).end();return;
    }
    if(Date.now()-since>=60000){count=0;since=Date.now()}
    if(++count>3000){res.writeHead(429).end();return}
    if(req.url!=='/enroll'||req.method!=='POST'||!/^application\/json(?:; charset=utf-8)?$/i.test(req.headers['content-type']||'')){
      res.writeHead(400).end();return;
    }
    let raw='';
    req.on('error',()=>res.destroy());
    req.on('data',b=>{raw+=b;if(raw.length>1024)req.destroy()});
    req.on('end',()=>{
      try{const response=redeem(dir,JSON.parse(raw));
        res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify(response))}
      catch{res.writeHead(403).end()}
    });
  });
}
module.exports={init,issue,redeem,listener};
if(require.main===module){
  process.umask(0o077);
  const [cmd,dir,arg,out]=process.argv.slice(2);
  if(cmd==='init')init(dir);
  else if(cmd==='issue')fs.writeFileSync(out,issue(dir,arg),{flag:'wx',mode:0o600});
  else if(cmd==='serve')listener(dir,{cert:fs.readFileSync(process.env.TLS_CERT),key:fs.readFileSync(process.env.TLS_KEY)}).listen(9444,process.env.BIND||'127.0.0.1');
  else throw Error('init DIR | issue DIR SCOPE OUTPUT | serve DIR');
}
