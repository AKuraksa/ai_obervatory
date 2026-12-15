// Synthetic feasibility experiment only. No OS, browser or network collection.
const assert = require('node:assert/strict');
const test = require('node:test');
const validBrowser = require('../sensor/contract.js');
const vocabulary = new Map([
  ['inventory', ['cursor','ollama','claude-desktop']],
  ['ideInventory', ['github-copilot','continue']],
  ['running', ['cursor','ollama','claude-desktop']],
  ['dns', ['openai','anthropic']],
  ['provider', ['github-copilot']]
]);

// Only already-reduced daily organizational counters may cross this mock boundary.
function project(row) {
  if (!row || Object.getPrototypeOf(row)!==Object.prototype ||
      Object.keys(row).sort().join(',')!=='count,day,signal,tool' ||
      typeof row.day!=='string' || !/^\d{4}-\d\d-\d\d$/.test(row.day) ||
      !Number.isFinite(Date.parse(row.day)) || new Date(row.day).toISOString().slice(0,10)!==row.day ||
      !Number.isSafeInteger(row.count) || row.count<0 ||
      !vocabulary.get(row.signal)?.includes(row.tool)) throw Error('Rejected');
  return {day:row.day,signal:row.signal,tool:row.tool,count:row.count};
}
const sample={day:'2026-01-01',signal:'inventory',tool:'cursor',count:1};
test('no promotion of presence or lookup to interaction or transfer',()=>{
  for(const [signal,tools] of vocabulary) for(const tool of tools){
    const row=project({...sample,signal,tool});
    assert.equal(row.signal,signal);
    assert.equal(validBrowser(row,['chatgpt']),false);
  }
  for(const signal of ['interaction','upload','confirmed','provider','dns'])
    assert.throws(()=>project({...sample,signal}),/^Error: Rejected$/);
});
test('reject additional data, ambiguous runtimes and identifiers without echo',()=>{
  const marker=crypto.randomUUID();
  for(const key of ['user','host','ip','command','path','prompt','model','domain','extensionId','sourceCode'])
    assert.throws(()=>project({...sample,[key]:marker}),/^Error: Rejected$/);
  for(const tool of ['node','python','java','code','devenv',marker])
    assert.throws(()=>project({...sample,signal:'running',tool}),/^Error: Rejected$/);
  for(const count of [-1,0.5,Infinity,'1',null])assert.throws(()=>project({...sample,count}));
  assert.throws(()=>project({...sample,day:'2026-02-31'}));
  assert(!JSON.stringify(project(sample)).includes(marker));
});
