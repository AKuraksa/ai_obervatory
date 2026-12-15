(async()=>{
 const adapter=adapters.get(services[location.origin]);
 if(!adapter||window!==top||chrome.extension.inIncognitoContext)return;
 const stop=new AbortController(),signal=stop.signal;
 chrome.storage.onChanged.addListener((_,area)=>{if(area==='managed')stop.abort()});
 if(await chrome.runtime.sendMessage({authorize:true})!==true||signal.aborted)return;
 let pending=new WeakMap(),drift=false;
 const handled=new WeakSet(),budget=new Map();
 function emit(event){
  if(signal.aborted)return;
  try{chrome.runtime.sendMessage(event).catch(()=>stop.abort())}catch{stop.abort()}
 }
 function note(diagnostic){
  const n=budget.get(diagnostic)||0;
  if(n<16){budget.set(diagnostic,n+1);emit({diagnostic})}
 }
 function unknown(){
  if(!drift){
   drift=true;note('layout');
   emit({kind:'coverage',source:'form',confidence:'unknown'});
  }
 }
 function reset(){pending=new WeakMap()}
 window.navigation?.addEventListener('currententrychange',reset,{signal});
 for(const name of ['pagehide','popstate','hashchange'])window.addEventListener?.(name,reset,{signal});
 const valid=root=>root&&root.querySelector(adapter.editor)&&root.querySelector(adapter.send);
 function visit(){
  if(signal.aborted||document.visibilityState!=='visible')return;
  document.removeEventListener('visibilitychange',visit);
  emit({kind:'visit',source:'document',confidence:'observed'});
  if(!Array.from(document.querySelectorAll('form,'+adapter.container)).some(valid))unknown();
  for(const capability of ['microphone','camera','geolocation','notifications','clipboard-read','clipboard-write']){
   (async()=>{
    let state='unknown';
    try{
     const result=await navigator.permissions.query({name:capability});
     if(['prompt','granted','denied'].includes(result.state))state=result.state;
    }catch(error){if(error instanceof TypeError)state='unsupported';note('permission')}
    const missing=['unknown','unsupported'].includes(state);
    emit({kind:'permission',capability,state,source:missing?'unavailable':'browser_query',confidence:missing?'unknown':'observed'});
   })();
  }
 }
 document.addEventListener('visibilitychange',visit,{signal});visit();
 function observe(e){
  if(signal.aborted||!chrome.runtime.id||!e.isTrusted||!(e.target instanceof Element)||handled.has(e))return;
  handled.add(e);
  const target=e.target;
  const form=target.closest('form');
  const root=valid(form)?form:target.closest(adapter.container);
  if(!valid(root)){if(root||form?.querySelector(adapter.editor)||target.closest(adapter.send)){reset();unknown()}return}
  const editor=root.querySelector(adapter.editor);
  let group=pending.get(root);
  if(group&&(group.editor!==editor||group.input&&!root.contains(group.input))){
   pending.delete(root);group=null;
  }
  if(e.type==='reset'||(e.type==='click'&&target.closest(adapter.remove))){
   pending.delete(root);
   if(group?.items.length===1&&group.input)emit({...group.items[0],state:'removed'});
   return;
  }
  const picker=e.type==='change'&&target.matches('input[type=file]');
  if(picker||e.type==='drop'){
   const files=picker?target.files:e.dataTransfer?.files;
   if(!files||(!picker&&!files.length))return;
   if(files.length>16)note(files.length>32?'overflow33plus':'overflow17to32');
   const items=batch(files,picker?'picker':'drop');
   if(group?.input===target)for(const item of group.items)emit({...item,state:items.length?'replaced':'removed'});
   pending.delete(root);
   if(items.length)pending.set(root,{editor,input:picker?target:null,items});
   items.forEach(emit);return;
  }
  if(e.type!=='click'||target.closest('[disabled],[aria-disabled=true]'))return;
  const send=target.closest(adapter.send);
  if(!send||send!==root.querySelector(adapter.send))return;
  pending.delete(root);
  emit({kind:'interaction',source:'send_click',confidence:'inferred'});
  if(group)for(const item of group.items)emit({...item,source:'adapter_submit',state:'attempted',confidence:'inferred'});
 }
 for(const name of ['change','reset','click','drop']){
  document.addEventListener(name,e=>{try{observe(e)}catch{reset();note('observer')}},{capture:true,passive:true,signal});
 }
})().catch(()=>console.warn('Observatory authorization unavailable'));
