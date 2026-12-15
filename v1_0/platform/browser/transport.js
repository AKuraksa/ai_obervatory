const pending = new Set();
chrome.storage.onChanged.addListener((changes,area)=>{
  if (authorizationChanged(changes,area)) for (const job of pending) job.abort();
});
async function sendOnce(event,owner,epoch) {
  if (pending.size >= 48) return;
  const job = new AbortController();
  pending.add(job);
  try {
    const body = JSON.stringify(event);
    const auth = await identity();
    if (!auth || auth.id!==owner || job.signal.aborted) return;
    const sig = await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},auth.key,new TextEncoder().encode(body));
    const headers = {'Content-Type':'application/json','X-Key':auth.id,'X-Scope':auth.scope,'X-Public':auth.spki,'X-Grant':auth.grant,
      'X-Signature':btoa(String.fromCharCode(...new Uint8Array(sig)))};
    for (let attempt=0; attempt<3; attempt++) {
      if (attempt) {
        await new Promise(resolve=>setTimeout(resolve,attempt*1000+Math.random()*500));
        if ((await identity())?.id !== auth.id) return;
      }
      if (job.signal.aborted || generation!==epoch) return;
      try {
        const response = await fetch(auditOrigin+'/events',{
          method:'POST',headers,body,credentials:'omit',referrerPolicy:'no-referrer',
          redirect:'error',cache:'no-store',signal:AbortSignal.any([job.signal,AbortSignal.timeout(5000)])
        });
        response.body?.cancel().catch(()=>{});
        return response.status===204;
      } catch { diagnose('transport'); }
    }
  } finally { pending.delete(job); }
}
