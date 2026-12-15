// Separate registration authority. Only the signed enrollment grant is consumed.
async function register(){
  const epoch=generation,policy=await authorizedPolicy();
  if(!policy)return;
  const local=Object.keys(policy).length===0;
  const voucher=local?localTicket:policy.Voucher;
  if(typeof voucher!=='string'||!/^[a-f0-9]{64}$/.test(voucher))return;
  if(local?!localAuthority:(!policy.Enabled||policy.Authority!==issuerAnchor||policy.Scope!==installScope))return;
  if(await identity())return;
  const db=await new Promise((ok,no)=>{
    const r=indexedDB.open('enrollment',1);
    r.onupgradeneeded=()=>r.result.createObjectStore('keys');
    r.onerror=no;r.onsuccess=()=>ok(r.result);
  });
  const put=(value,op)=>new Promise((ok,no)=>{
    const t=db.transaction('keys','readwrite');
    t.objectStore('keys')[op](value,'profile');
    t.oncomplete=ok;t.onabort=no;
  });
  try{
    let pair=await new Promise((ok,no)=>{
      const r=db.transaction('keys').objectStore('keys').get('profile');
      r.onsuccess=()=>ok(r.result);r.onerror=no;
    });
    if(!pair){
      pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
      await put(pair,'add');
    }
    const enc=s=>new TextEncoder().encode(s);
    const b64=buf=>btoa(String.fromCharCode(...new Uint8Array(buf)));
    const from64=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
    const pub=await crypto.subtle.exportKey('spki',pair.publicKey);
    const id=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',pub)),n=>n.toString(16).padStart(2,'0')).join('');
    if(installScope==='profile'&&policy.ApprovedKey!==id)return;
    const alg={name:'ECDSA',hash:'SHA-256'};
    const proof=b64(await crypto.subtle.sign(alg,pair.privateKey,enc('obs-proof-v1|'+voucher)));
    if(epoch!==generation||!await authorizedPolicy())return;
    const job=new AbortController();
    pending.add(job);
    try{
    const response=await fetch(issuerOrigin+'/enroll',{method:'POST',credentials:'omit',cache:'no-store',
      redirect:'error',referrerPolicy:'no-referrer',signal:AbortSignal.any([job.signal,AbortSignal.timeout(6000)]),
      headers:{'Content-Type':'application/json'},body:JSON.stringify({token:voucher,spki:b64(pub),proof})});
    if(response.status!==200){diagnose('enrollment');return;}
    const grant=(await response.json()).grant;
    if(typeof grant!=='string'||grant.length!==88)return;
    const anchor=await crypto.subtle.importKey('spki',from64(issuerAnchor),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    if(epoch===generation&&await crypto.subtle.verify(alg,anchor,from64(grant),enc('obs-enroll-v1|'+installScope+'|'+id)))
      await put({...pair,scope:installScope,grant},'put');
    }finally{pending.delete(job)}
  }finally{db.close()}
}
async function initialize(){
  for(const ms of [0,2000,5000]){
    if(ms)await new Promise(resolve=>setTimeout(resolve,ms));
    try{await register();flush().catch(()=>diagnose('queue'));return}catch{diagnose('enrollment')}
  }
};
let registering;
function enroll(){
  if(!registering)registering=initialize().finally(()=>{registering=undefined});
  return registering;
}
// A worker can start before or without an install/startup notification.
enroll();
chrome.runtime.onInstalled.addListener(enroll);
chrome.runtime.onStartup.addListener(enroll);
chrome.storage.onChanged.addListener((changes,area)=>{if(authorizationChanged(changes,area))Promise.resolve(registering).then(enroll)});
