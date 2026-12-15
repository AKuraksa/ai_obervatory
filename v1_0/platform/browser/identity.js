// Local credentials are delivered out of band. No enrollment messages from pages or ingest.
async function authorizedPolicy(){
  const policy=await chrome.storage.managed.get();
  if(installScope==='local'){
    if(Object.keys(policy).length || !localAuthority || (await chrome.storage.local.get('disabled')).disabled)return;
  }else{
    if(policy.Enabled!==true||policy.Scope!==installScope||policy.Authority!==issuerAnchor)return;
    if(Object.keys(policy).some(k=>!['Enabled','Scope','Authority','ApprovedKey','Voucher'].includes(k)))return;
    if(installScope==='fleet'?policy.ApprovedKey!==undefined:!/^[a-f0-9]{64}$/.test(policy.ApprovedKey||''))return;
    if(policy.Voucher!==undefined&&!/^[a-f0-9]{64}$/.test(policy.Voucher))return;
  }
  return policy;
}
async function identity() {
  const policy=await authorizedPolicy();
  if(!policy)return;
  const scope=installScope,local=scope==='local';
  const pair = await new Promise((resolve,reject)=>{
    const req = indexedDB.open('enrollment',1);
    req.onupgradeneeded = () => req.transaction.abort();
    req.onerror = () => resolve(undefined);
    req.onsuccess = () => {
      const db = req.result;
      try {
        const get = db.transaction('keys').objectStore('keys').get('profile');
        get.onsuccess = () => resolve(get.result);
        get.onerror = () => reject();
      } catch { reject(); } finally { db.close(); }
    };
  });
  if (!pair || pair.privateKey.extractable || pair.privateKey.algorithm.namedCurve !== 'P-256') return;
  const spki = await crypto.subtle.exportKey('spki',pair.publicKey);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',spki));
  const id = Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('');
  if (scope==='profile' && id !== policy.ApprovedKey) return;
  const anchor = local ? localAuthority : policy.Authority;
  if (typeof anchor!=='string' || anchor.length!==124 || pair.scope!==scope ||
      typeof pair.grant!=='string' || pair.grant.length!==88) return;
  const decode = s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const authority = await crypto.subtle.importKey('spki',decode(anchor),
    {name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const claim = new TextEncoder().encode('obs-enroll-v1|'+scope+'|'+id);
  if (await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},authority,decode(pair.grant),claim))
    return {id,key:pair.privateKey,scope,grant:pair.grant,spki:btoa(String.fromCharCode(...new Uint8Array(spki)))};
}
