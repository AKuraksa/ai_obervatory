// Trusted extension contexts only. All retries use the original event, grant owner and UUID.
const storage=chrome.storage.local;
const ready=storage.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
let writes=Promise.resolve(),generation=0;
const active=new Set();
function update(change){
 const operation=writes.then(async()=>{
  await ready;
  const {outbox}=await storage.get('outbox');
  const now=Date.now();
  const items=Array.isArray(outbox)?outbox.slice(-128).filter(x=>x&&
   Number.isSafeInteger(x.created)&&x.created<=now&&now-x.created<86400000&&
   Number.isSafeInteger(x.attempt)&&x.attempt>=0&&x.attempt<=8&&
   Number.isSafeInteger(x.next)&&x.next<=now+3600000&&typeof x.owner==='string'&&
   project(x.event,installScope,valid,Object.values(services),[])):[];
  change(items);
  await storage.set({outbox:items.slice(-128)});
  return items;
 });
 writes=operation.catch(()=>diagnose('queue'));
 return operation;
}
async function transmit(item){
 const id=item.event.id;
 if(active.has(id)||active.size>=48||item.next>Date.now())return;
 active.add(id);
 const epoch=generation;
 try{
  const auth=await identity();
  if(!auth||auth.id!==item.owner||epoch!==generation)return;
  const delivered=await sendOnce(item.event,auth.id,epoch);
  await update(items=>{
   const index=items.findIndex(x=>x.event.id===id);
   if(index<0)return;
   if(delivered)items.splice(index,1);
   else{
    const x=items[index];
    x.attempt=Math.min(8,x.attempt+1);
    x.next=Date.now()+Math.ceil(10000*2**x.attempt*(0.5+Math.random()/2));
   }
  });
 }finally{active.delete(id)}
}
async function deliver(event){
 const epoch=generation,auth=await identity();
 if(!auth||epoch!==generation)return;
 const item={owner:auth.id,event,attempt:0,created:Date.now(),next:0};
 await update(items=>{if(epoch===generation)items.push(item)});
 if(epoch===generation)await transmit(item);
}
async function flush(){
 const auth=await identity();if(!auth)return;
 const items=await update(()=>{});
 await Promise.allSettled(items.filter(x=>x.owner===auth.id&&x.next<=Date.now()).slice(0,16).map(transmit));
}
chrome.storage.onChanged.addListener((changes,area)=>{
 if(authorizationChanged(changes,area)){generation++;update(items=>items.splice(0)).catch(()=>diagnose('queue'))}
});
chrome.alarms.onAlarm.addListener(a=>{if(a.name==='retry')flush().catch(()=>diagnose('queue'))});
chrome.alarms.create('retry',{periodInMinutes:1}).catch(()=>diagnose('queue'));
