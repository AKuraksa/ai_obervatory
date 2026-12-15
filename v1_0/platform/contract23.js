// v3 browser and infrastructure projection. The legacy validator supplies the common envelope.
function project(e,scope,legacy,web,inventory){
 if(!e||e.v!==3||e.registry!==2||!legacy({...ePlaceholder(e)},['chatgpt']))return;
 function ePlaceholder(x){return {id:x.id,day:x.day,sensor:x.sensor,registry:1,v:1,kind:'visit',service:'chatgpt',source:'document',confidence:'observed'}}
 const exact=(...extra)=>{
  const keys=['v','sensor','registry','id','day','kind','service','source','confidence',...extra];
  return Object.keys(e).length===keys.length&&keys.every(k=>Object.hasOwn(e,k));
 };
 const signal=(kind,source,c='observed')=>e.kind===kind&&e.source===source&&e.confidence===c;
 const row=(channel,detail='',size='',state='')=>[channel,e.service,e.kind,e.source,detail,size,state,e.confidence];
 if(['linux','darwin','network'].includes(scope)){
  if(!exact())return;
  if(scope==='network')return web.includes(e.service)&&['dns','pihole','opnsense','wazuh'].includes(e.source)&&signal('network',e.source)?row(scope):undefined;
  if(scope==='linux'&&e.service==='llama-cpp'&&signal('inference','token_counter'))return row(scope);
  const entry=inventory.find(x=>x.id===e.service&&x.status==='experimental'&&x.os.includes(scope));
  if(signal('coverage','probe')&&e.service==='partial')return row(scope);
  if(entry?.pkg&&signal('installed','npm')||entry?.extension&&signal('extension','manifest')||
     e.service==='ollama'&&signal('installed','binary','inferred'))return row(scope);
  return;
 }
 if(!['fleet','profile','local'].includes(scope)||!web.includes(e.service))return;
 if(exact()&&(signal('visit','document')||signal('interaction','send_click','inferred')||
    signal('coverage','form','unknown')))return row('browser');
 if(exact('capability','state')&&['microphone','camera','geolocation','notifications','clipboard-read','clipboard-write'].includes(e.capability)&&
    (['granted','denied','prompt'].includes(e.state)&&signal('permission','browser_query')||
     ['unknown','unsupported'].includes(e.state)&&signal('permission','unavailable','unknown')))return row('browser',e.capability,'',e.state);
 if(exact('type','size','state','outcome')&&e.outcome==='unknown'&&
 ['document','spreadsheet','presentation','pdf','image','audio','video','archive','source','structured','other','unknown'].includes(e.type)&&
 ['lt100k','lt1m','lt10m','lt100m','ge100m','unknown'].includes(e.size)&&
 (['selected','removed','replaced'].includes(e.state)&&signal('file','picker')||e.state==='dropped'&&signal('file','drop')||e.state==='attempted'&&signal('file','adapter_submit','inferred')))return row('browser',e.type,e.size,e.state);
}
if(typeof module!=='undefined')module.exports=project;
