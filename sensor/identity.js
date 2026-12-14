// Local credentials are delivered out of band. No enrollment messages from pages or ingest.
async function identity() {
  const policy = await chrome.storage.managed.get();
  const local = Object.keys(policy).length === 0;
  if (local && !localAuthority) return;
  if (!local && policy.Enabled !== true) return;
  const scope = local ? 'local' : policy.Scope;
  if (!local && !['fleet','profile'].includes(scope)) return;
  if (!local && Object.keys(policy).some(k=>!['Enabled','Scope','Authority','ApprovedKey'].includes(k))) return;
  if (scope==='fleet' && policy.ApprovedKey !== undefined) return;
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
    return {id,key:pair.privateKey};
}
