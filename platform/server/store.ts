import {Pool} from 'pg';
import {PGlite} from '@electric-sql/pglite';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
type DB={query:(sql:string,args?:any[])=>Promise<{rows:any[]}>};
type Observation={id:string,uuid:string,hash:string,day:string,fields:string[],inventory?:{hostname:string,stamp:number}};
export class Store{
  private pg?:Pool;
  private lite?:PGlite;
  constructor(url?:string,dir?:string){
    if(url)this.pg=new Pool({connectionString:url,max:12,connectionTimeoutMillis:4000,statement_timeout:8000});
    else if(dir)this.lite=new PGlite(dir);
    else throw Error('DATABASE_URL or explicit LAB_DATA required');
  }
  async tx<T>(fn:(q:DB)=>Promise<T>):Promise<T>{
    if(this.lite)return this.lite.transaction(async t=>fn(t));
    const c=await this.pg!.connect();
    try{await c.query('BEGIN');const result=await fn(c);await c.query('COMMIT');return result}
    catch(e){await c.query('ROLLBACK');throw e}
    finally{c.release()}
  }
  async migrate(){
    const sql=readFileSync(join(__dirname,'../migrations/001.sql'),'utf8');
    await this.tx(async c=>{for(const s of sql.split(';'))if(s.trim())await c.query(s)});
  }
  async accept(o:Observation){
    return this.tx(async c=>{
      await c.query('INSERT INTO sensors(handle,module) VALUES($1,$2) ON CONFLICT DO NOTHING',[o.id,o.fields[0]]);
      const sensor=(await c.query('SELECT module,revoked FROM sensors WHERE handle=$1 FOR UPDATE',[o.id])).rows[0];
      if(sensor.revoked||sensor.module!==o.fields[0])return 403;
      const inserted=await c.query('INSERT INTO receipts VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING digest',[o.id,o.uuid,o.hash,o.day]);
      if(!inserted.rows.length){
        const prior=await c.query('SELECT digest FROM receipts WHERE handle=$1 AND uuid=$2',[o.id,o.uuid]);
        return prior.rows[0]?.digest===o.hash?204:409;
      }
      await c.query('UPDATE sensors SET last_day=greatest(last_day,$2::date) WHERE handle=$1',[o.id,o.day]);
      if(o.inventory)await c.query('UPDATE sensors SET hostname=$2,named_at=$3 WHERE handle=$1 AND (named_at IS NULL OR named_at<$3)',[o.id,o.inventory.hostname,o.inventory.stamp]);
      const contributor=createHash('sha256').update(JSON.stringify([o.day,...o.fields,o.id])).digest('hex');
      await c.query(`INSERT INTO daily VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,ARRAY[$10::text])
        ON CONFLICT(day,module,service,kind,source,detail,size,state,confidence) DO UPDATE
        SET n=daily.n+1,contributors=CASE WHEN cardinality(daily.contributors)>=5 OR $10=ANY(daily.contributors)
        THEN daily.contributors ELSE array_append(daily.contributors,$10) END`,[o.day,...o.fields,contributor]);
      return 204;
    });
  }
  async retain(days:number){
    if(!Number.isInteger(days)||days<2||days>365)throw Error('Retention 2..365 days');
    await this.tx(async c=>{
      await c.query("DELETE FROM receipts WHERE day < (now() at time zone 'UTC')::date - 1");
      await c.query("DELETE FROM daily WHERE day < (now() at time zone 'UTC')::date - $1::integer + 1",[days]);
      await c.query("DELETE FROM operations WHERE at_time < now()-interval '90 days'");
      await c.query("DELETE FROM sensors WHERE NOT revoked AND last_day < (now() at time zone 'UTC')::date - $1::integer + 1",[days]);
    });
  }
  async label(id:string,name:string,actor='admin'){
    return this.tx(async c=>{
      const r=await c.query('UPDATE sensors SET hostname=$2 WHERE handle=$1 AND named_at IS NULL AND NOT revoked RETURNING handle',[id,name||null]);
      if(!r.rows.length)return false;
      await c.query("INSERT INTO operations(actor,action,target) VALUES($1,'inventory-label',$2)",[actor,id]);
      return true;
    })
  }
  async revoke(id:string,actor='admin'){
    return this.tx(async c=>{
      await c.query("INSERT INTO sensors(handle,module,revoked) VALUES($1,'blocked',true) ON CONFLICT(handle) DO UPDATE SET revoked=true,hostname=NULL,named_at=NULL",[id]);
      await c.query("INSERT INTO operations(actor,action,target) VALUES($2,'revoke',$1)",[id,actor]);
    });
  }
  async report(role:string,actor=role){
    return this.tx(async c=>{
      await c.query("INSERT INTO operations(actor,action) VALUES($1,'report')",[actor]);
      const minimum=process.env.SUPPRESS_SMALL==='1'?5:0;
      const rows=(await c.query("SELECT to_char(day,'YYYY-MM-DD') AS day,module,service,kind,source,detail,size,state,confidence,n::int FROM daily WHERE cardinality(contributors)>=$1 ORDER BY daily.day DESC, n DESC",[minimum])).rows;
      const totals=(await c.query("SELECT count(*)::int AS known, count(*) FILTER(WHERE NOT revoked AND last_day >= (now() at time zone 'UTC')::date-6)::int AS active FROM sensors")).rows[0];
      const keys=role==='admin'?(await c.query("SELECT handle,hostname,(named_at IS NOT NULL) AS reported,module,to_char(last_day,'YYYY-MM-DD') AS day,revoked FROM sensors ORDER BY lower(hostname) NULLS LAST,handle")).rows:[];
      const history=role==='admin'?(await c.query("SELECT actor,action,to_char(at_time at time zone 'UTC','YYYY-MM-DD HH24:MI') AS time FROM operations ORDER BY at_time DESC LIMIT 25")).rows:[];
      return {role,rows,totals,keys,history,minimum};
    });
  }
  async close(){await this.pg?.end();await this.lite?.close()}
}
