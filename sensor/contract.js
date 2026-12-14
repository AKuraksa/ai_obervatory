// The same closed projection is checked at both trust boundaries.
function valid(e, servicesList) {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return false;
  const keys = ['v','sensor','registry','id','day','service','kind','source','confidence'];
  const today = Date.now();
  if (e.v !== 1 || e.sensor !== 1 || e.registry !== 1 || !servicesList.includes(e.service) ||
      typeof e.id !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(e.id) ||
      ![today,today-86400000].some(t => new Date(t).toISOString().slice(0,10) === e.day)) return false;
  const signal = (s,c) => e.source === s && e.confidence === c;
  let ok = false;
  switch (e.kind) {
    case 'visit': ok = signal('document','observed'); break;
    case 'interaction': ok = signal('send_click','inferred'); break;
    case 'file':
      keys.push('type','size','state','outcome');
      ok = e.outcome === 'unknown' &&
        ['unknown','document','image','archive','other'].includes(e.type) &&
        ['zero','small','medium','large'].includes(e.size) &&
        ((e.state === 'selected' && (signal('picker','observed') || signal('drop','observed'))) ||
         (e.state === 'attempted' && signal('adapter_submit','inferred')));
      break;
    case 'permission':
      keys.push('capability','state');
      ok = ['microphone','camera','geolocation','notifications'].includes(e.capability) &&
        (e.state === 'unknown' ? signal('unavailable','unknown') :
         ['granted','denied','prompt'].includes(e.state) && signal('browser_query','observed'));
  }
  return ok && Object.keys(e).length === keys.length && keys.every(k => Object.hasOwn(e,k));
}
if (typeof module !== 'undefined') module.exports = valid;
