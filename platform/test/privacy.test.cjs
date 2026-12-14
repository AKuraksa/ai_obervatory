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
 }finally{await s.close();delete process.env.SUPPRESS_SMALL}
});
