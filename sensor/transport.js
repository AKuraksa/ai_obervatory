const pending = new Set();
chrome.storage.onChanged.addListener((_,area)=>{
  if (area==='managed') for (const job of pending) job.abort();
});
async function deliver(event) {
  if (pending.size >= 16) return;
  const job = new AbortController();
  pending.add(job);
  try {
    const body = JSON.stringify(event);
    const auth = await identity();
    if (!auth || job.signal.aborted) return;
    const sig = await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},auth.key,new TextEncoder().encode(body));
    const headers = {'Content-Type':'application/json','X-Key':auth.id,
      'X-Signature':btoa(String.fromCharCode(...new Uint8Array(sig)))};
    for (let attempt=0; attempt<3; attempt++) {
      if (attempt) {
        await new Promise(resolve=>setTimeout(resolve,attempt*1000));
        if ((await identity())?.id !== auth.id) return;
      }
      if (job.signal.aborted) return;
      try {
        const response = await fetch('https://127.0.0.1:9443/events',{
          method:'POST',headers,body,credentials:'omit',referrerPolicy:'no-referrer',
          redirect:'error',cache:'no-store',signal:AbortSignal.any([job.signal,AbortSignal.timeout(5000)])
        });
        response.body?.cancel().catch(()=>{});
        return;
      } catch { /* Retry only transport failures, never follow response instructions. */ }
    }
  } finally { pending.delete(job); }
}
