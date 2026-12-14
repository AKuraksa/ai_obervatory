const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {Store}=require('../dist/store');
test('five independent keys required per cell, repeats do not qualify',async()=>{
 const s=new Store(undefined,'memory://');process.env.SUPPRESS_SMALL='1';
 try{
 await s.migrate();
 for(let i=0;i<6;i++){
   await s.accept({id:String(Math.max(0,i-1)),uuid:crypto.randomUUID(),day:'2026-01-01',hash:'test',fields:['browser','chatgpt','visit','document','','','','observed']});
   assert.equal((await s.report('viewer')).rows.length,i===5?1:0);
 }
 const hidden={id:'0',uuid:crypto.randomUUID(),day:'2026-01-01',hash:'test',fields:['network','chatgpt','network','dns','','','','observed']};
 await s.accept(hidden);
 await s.accept({...hidden,uuid:crypto.randomUUID(),day:'2026-01-02'});
 for(const role of ['viewer','admin']){
  const report=await s.report(role);
  assert.equal(report.rows.length,1);
  assert.equal(report.rows[0].module,'browser');
  assert.equal(report.rows[0].n,6);
 }
 }finally{await s.close();delete process.env.SUPPRESS_SMALL}
});
