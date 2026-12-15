import 'reflect-metadata';
import {Module,Controller,Get,Post,Req,Res} from '@nestjs/common';
import {NestFactory} from '@nestjs/core';
import {Request,Response} from 'express';
import {readFileSync} from 'node:fs';
import {timingSafeEqual,createHash} from 'node:crypto';
import {Store} from './store';
const {authenticate,key}=require('../protocol.cjs');
class Budget{
  private since=0;private count=0;private keys=new Map<string,number>();
  allow(id?:string){
    if(Date.now()-this.since>=60000){this.keys.clear();this.count=0;this.since=Date.now()}
    if(!id)return ++this.count<=60000;
    const n=(this.keys.get(id)||0)+1;
    this.keys.set(id,n);return n<=180;
  }
}
export async function start(db:Store,publicKey:string,admin:string,viewer:string,tls?:{key:Buffer,cert:Buffer},port=9443,management=9081,host='127.0.0.1'){
  if(![admin,viewer].every(x=>/^[a-f0-9]{64}$/.test(x))||admin===viewer)throw Error('Distinct random admin and viewer keys required');
  const issuer=key(publicKey),limit=new Budget();
  await db.migrate();
  const prune=()=>db.retain(Number(process.env.RETENTION_DAYS||30));
  await prune();
  @Controller()
  class Ingest{
    @Get('health') live(@Res() res:Response){res.status(204).end()}
    @Get('ready') async ready(@Res() res:Response){
      try{await db.tx(async q=>{
        const {rows}=await q.query(`SELECT max(version) AS version FROM migrations`);
        if(rows[0]?.version!==2)throw Error();
        for(const table of ['sensors','receipts','daily','operations']){
          await q.query('SELECT * FROM '+table+' LIMIT 0');
          for(const privilege of ['SELECT','INSERT','UPDATE','DELETE']){
            const r=await q.query('SELECT has_table_privilege(current_user,$1::text,$2::text) AS ok',[table,privilege]);
            if(!r.rows[0]?.ok)throw Error();
          }
        }
      });res.status(204).end()}
      catch{res.status(503).end()}
    }
    @Post('events') async post(@Req() req:Request,@Res() res:Response){
      const end=(status:number)=>res.status(status).end();
      if(!limit.allow())return end(429);
      if(req.originalUrl!=='/events'||!/^application\/json(?:; charset=utf-8)?$/i.test(req.headers['content-type']||'')||req.headers['content-encoding'])return end(400);
      if(Number(req.headers['content-length'])>1024)return end(413);
      let body=Buffer.alloc(0);
      try{
        for await(const b of req){if(body.length+b.length>1024)return end(413);body=Buffer.concat([body,b])}
        const o=authenticate(body,req.headers,issuer);
        if(typeof o==='number')return end(o);
        if(!limit.allow(o.id))return end(429);
        return end(await db.accept(o));
      }catch{return end(503)}
    }
  }
  function role(req:Request){
    const value=Buffer.from(req.headers.authorization||'');
    if(process.env.ACCOUNTS){
      if(!/^Bearer [0-9a-f]{64}$/.test(value.toString()))return;
      const digest=createHash('sha256').update(value.subarray(7)).digest('hex');
      for(const line of readFileSync(process.env.ACCOUNTS,'utf8').split('\n')){
        const [actor,r,h]=line.split(' ');
        if(h===digest&&/^[a-z0-9_-]{1,32}$/.test(actor)&&['admin','viewer'].includes(r)){
          resActors.set(req,actor);return r;
        }
      }
      return;
    }
    for(const [name,secret] of [['admin',admin],['viewer',viewer]]){
      const expected=Buffer.from('Bearer '+secret);
      if(value.length===expected.length&&timingSafeEqual(value,expected))return name;
    }
  }
  const resActors=new WeakMap<Request,string>();
  @Controller()
  class Manage{
    @Get('report') async report(@Req() req:Request,@Res() res:Response){
      const r=role(req);if(!r)return res.status(401).end();
      try{return res.set('Cache-Control','no-store').json(await db.report(r,resActors.get(req)))}
      catch{return res.status(503).end()}
    }
    @Post('label/:id') async label(@Req() req:Request,@Res() res:Response){
      if(role(req)!=='admin')return res.status(403).end();
      const id=String(req.params.id),value=req.headers['x-inventory-name'];
      if(!/^[a-f0-9]{64}$/.test(id)||typeof value!=='string'||(value!=='-'&&!/^(?=.*[a-zA-Z])[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(value)))return res.status(400).end();
      return res.status(await db.label(id,value==='-'?'':value,resActors.get(req))?204:409).end();
    }
    @Post('revoke/:id') async revoke(@Req() req:Request,@Res() res:Response){
      if(role(req)!=='admin')return res.status(403).end();
      const id=String(req.params.id);if(!/^[a-f0-9]{64}$/.test(id))return res.status(400).end();
      await db.revoke(id,resActors.get(req));res.status(204).end();
    }
  }
  @Module({controllers:[Ingest]}) class Public{}
  @Module({controllers:[Manage]}) class Private{}
  const api=await NestFactory.create(Public,{logger:false,bodyParser:false,httpsOptions:tls});
  const control=await NestFactory.create(Private,{logger:false,bodyParser:false});
  const reads=new Budget();
  control.use((req:Request,res:Response,next:()=>void)=>{
    if(!reads.allow()||(!role(req)&&!reads.allow('invalid')))return res.status(429).end();
    next();
  });
  api.use((req:Request,res:Response,next:()=>void)=>{
    if(!['POST /events','GET /health','GET /ready'].includes(req.method+' '+req.originalUrl))return res.status(405).end();
    next();
  });
  const a=await api.listen(port,host);
  a.requestTimeout=8000;a.headersTimeout=8000;
  const b=await control.listen(management,host);
  const timer=setInterval(()=>prune().catch(()=>console.error('Retention failure')),3600000);
  return {port:a.address().port,management:b.address().port,close:async()=>{clearInterval(timer);await api.close();await control.close();await db.close()}};
}
if(require.main===module){
  const env=process.env;
  const tls=env.INTERNAL_PROXY==='1'?undefined:{cert:readFileSync(env.TLS_CERT!),key:readFileSync(env.TLS_KEY!)};
  start(new Store(env.DATABASE_URL,env.LAB_DATA),readFileSync(env.ANCHOR!,'utf8').trim(),env.ADMIN_KEY!,env.VIEWER_KEY!,tls,9443,9081,env.BIND)
    .then(s=>{console.log('Receiver ready');for(const sig of ['SIGINT','SIGTERM'])process.once(sig,()=>s.close().then(()=>process.exit()))})
    .catch(()=>{console.error('Receiver startup failed');process.exit(1)});
}
