// One-shot trusted installation adapter for disposable Playwright profiles only.
// No code here is included in the running sensor or in the audit server.
module.exports=function offlineChannel(worker){
  if (!worker.url().startsWith('chrome-extension://') || !worker.url().endsWith('/worker.js'))
    throw Error('Expected the lab extension worker');
  async function prove(challenge){
    return worker.evaluate(async challenge=>{
      const db=await new Promise((resolve,reject)=>{
        const req=indexedDB.open('enrollment',1);
        req.onupgradeneeded=()=>req.result.createObjectStore('keys');
        req.onerror=()=>reject(Error('Key store unavailable'));
        req.onsuccess=()=>resolve(req.result);
      });
      try {
        const previous=await new Promise((resolve,reject)=>{
          const req=db.transaction('keys').objectStore('keys').get('profile');
          req.onsuccess=()=>resolve(req.result);
          req.onerror=()=>reject(Error('Key read failed'));
        });
        const pair=previous || await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
        if(pair.privateKey.extractable) throw Error('Invalid key');
        if(!previous) await new Promise((resolve,reject)=>{
          const tx=db.transaction('keys','readwrite');
          tx.objectStore('keys').add(pair,'profile');
          tx.oncomplete=resolve;
          tx.onabort=()=>reject(Error('Enrollment conflict'));
        });
        const bytes=new TextEncoder().encode('obs-proof-v1|'+challenge);
        const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,bytes);
        const spki=await crypto.subtle.exportKey('spki',pair.publicKey);
        return {spki:Array.from(new Uint8Array(spki)),signature:Array.from(new Uint8Array(signature))};
      } finally {db.close()}
    },challenge);
  }
  async function install({scope,grant,id}){
    return worker.evaluate(async ({scope,grant,id})=>{
      const db=await new Promise((resolve,reject)=>{
        const req=indexedDB.open('enrollment',1);
        req.onerror=()=>reject(Error('Enrollment unavailable'));
        req.onsuccess=()=>resolve(req.result);
      });
      try {
        const pair=await new Promise((resolve,reject)=>{
          const req=db.transaction('keys').objectStore('keys').get('profile');
          req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(Error('Enrollment failed'));
        });
        const der=await crypto.subtle.exportKey('spki',pair.publicKey);
        const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',der));
        if(Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('')!==id) throw Error('Key changed');
        await new Promise((resolve,reject)=>{
          const tx=db.transaction('keys','readwrite');
          tx.objectStore('keys').put({...pair,scope,grant},'profile');
          tx.oncomplete=resolve;tx.onabort=()=>reject(Error('Grant failed'));
        });
      } finally {db.close()}
    },{scope,grant,id});
  }
  return {prove,install};
};
