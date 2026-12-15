(async()=>{
 const applied=await chrome.storage.managed.get();
 const authorized=await authorizedPolicy();
 const grant=authorized&&await identity();
 document.querySelector('#status').textContent=installScope+' / '+
  (Object.keys(applied).length?'Managed settings loaded. ':'No managed settings loaded. ')+
  (grant?'Local grant valid. Delivery unverified.':authorized?'Enrollment pending.':'Inactive. Check applied policy. Reload policy or restart the browser if needed.');
 if(installScope==='profile'&&!grant){
  const button=document.querySelector('#prepare');
  button.hidden=false;
  button.onclick=async()=>{
   button.disabled=true;
   try{
    const key=await profileKey();
    document.querySelector('#details').textContent='Public key fingerprint for private approval '+key;
   }catch{document.querySelector('#details').textContent='Profile key unavailable'}
  };
 }
 if(installScope==='local'){
  const button=document.querySelector('#disable');
  button.hidden=false;
  button.onclick=async()=>{
   await chrome.storage.local.set({disabled:true,outbox:[]});
   chrome.runtime.reload();
  };
 }
 const counts=await chrome.runtime.sendMessage({status:true});
 document.querySelector('#details').textContent='Worker diagnostics since startup. '+Object.entries(counts||{}).map(([k,n])=>k+' '+n).join(', ');
})().catch(()=>document.querySelector('#status').textContent='Local check failed. Verify policy and enrollment.');

// This optional, local operation cannot authorize collection or contact the issuer.
async function profileKey(){
 const db=await new Promise((ok,no)=>{
  const req=indexedDB.open('enrollment',1);
  req.onupgradeneeded=()=>req.result.createObjectStore('keys');
  req.onsuccess=()=>ok(req.result);req.onerror=no;
 });
 try{
  let pair=await new Promise((ok,no)=>{
   const r=db.transaction('keys').objectStore('keys').get('profile');
   r.onsuccess=()=>ok(r.result);r.onerror=no;
  });
  if(!pair){
   pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
   await new Promise((ok,no)=>{
    const tx=db.transaction('keys','readwrite');
    tx.objectStore('keys').add(pair,'profile');
    tx.oncomplete=ok;tx.onabort=no;
   });
  }
  const bytes=await crypto.subtle.exportKey('spki',pair.publicKey);
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
 }finally{db.close()}
}
