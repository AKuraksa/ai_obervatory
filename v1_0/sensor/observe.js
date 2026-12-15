(async () => {
  const adapter = adapters.get(services[location.origin]);
  if (!adapter || window !== top) return;
  const stop = new AbortController();
  chrome.storage.onChanged.addListener((_,area) => {
    if (area === 'managed') stop.abort();
  });
  if (chrome.extension.inIncognitoContext ||
      await chrome.runtime.sendMessage({authorize:true}) !== true || stop.signal.aborted) return;
  const emit = event => {
    try { chrome.runtime.sendMessage(event).catch(() => {}); } catch {}
  };
  function visit() {
    if (stop.signal.aborted || document.visibilityState !== 'visible') return;
    document.removeEventListener('visibilitychange', visit);
    emit({kind:'visit', source:'document', confidence:'observed'});
    for (const capability of ['microphone','camera','geolocation','notifications']) {
      (async () => {
        let state = 'unknown';
        try {
          const result = await navigator.permissions.query({name:capability});
          if (['prompt','granted','denied'].includes(result.state)) state = result.state;
        } catch {}
        const unknown = state === 'unknown';
        emit({kind:'permission', capability, state, source:unknown?'unavailable':'browser_query',
          confidence:unknown?'unknown':'observed'});
      })();
    }
  }
  document.addEventListener('visibilitychange', visit,{signal:stop.signal});
  visit();

  function metadata(file) {
    const mime = file.type;
    const type = !mime ? 'unknown' : mime.startsWith('image/') ? 'image' :
      ['application/pdf','text/plain'].includes(mime) ? 'document' :
      mime === 'application/zip' ? 'archive' : 'other';
    const n = file.size;
    const size = n === 0 ? 'zero' : n <= 1048576 ? 'small' : n <= 10485760 ? 'medium' : 'large';
    return {type,size};
  }
  function files(list, source) {
    if (!list) return;
    for (let i=0; i<Math.min(16,list.length); i++) {
      const attempt = source === 'adapter_submit';
      emit({kind:'file', source, ...metadata(list[i]), state:attempt?'attempted':'selected',
        confidence:attempt?'inferred':'observed', outcome:'unknown'});
    }
  }
  function observe(e) {
    if (!e.isTrusted || !(e.target instanceof Element)) return;
    const form = e.target.closest('form');
    if (!form || !form.querySelector(adapter.editor) || !form.querySelector(adapter.send)) return;
    if (e.type === 'change' && e.target.matches('input[type=file]')) files(e.target.files,'picker');
    if (e.type === 'drop') files(e.dataTransfer?.files,'drop');
    if (e.type === 'click' && e.target.closest(adapter.send)?.closest('form') === form) {
      emit({kind:'interaction', source:'send_click', confidence:'inferred'});
      const input = form.querySelector('input[type=file]');
      if (input?.form === form) files(input.files,'adapter_submit');
    }
  }
  for (const name of ['change','drop','click']) {
    document.addEventListener(name, e => { try { observe(e); } catch {} }, {capture:true, passive:true,signal:stop.signal});
  }
})().catch(()=>{});
