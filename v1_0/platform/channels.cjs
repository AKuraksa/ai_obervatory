const {entries,origins}=require('./registry.cjs');
function identify(expected,meta){
 const e=entries.find(x=>x.id===expected&&x.status==='experimental');
 if(!e||!meta||typeof meta.name!=='string'||typeof meta.version!=='string'||!/^\d+\.\d+\.\d+([+-][A-Za-z0-9.-]+)?$/.test(meta.version))return;
 if(e.pkg&&e.pkg===meta.name)return {service:e.id,kind:'installed',source:'npm',confidence:'observed'};
 if(e.extension&&typeof meta.publisher==='string'&&e.extension.toLowerCase()===(meta.publisher+'.'+meta.name).toLowerCase())
  return {service:e.id,kind:'extension',source:'manifest',confidence:'observed'};
}
function network(host){
 if(typeof host!=='string'||!Object.hasOwn(origins,'https://'+host))return;
 return {service:origins['https://'+host],kind:'network',source:'dns',confidence:'observed'};
}
// Isolated interface accepts a pre-minimized daily fixture, never provider records.
function provider(x){
 if(!x||Object.keys(x).sort().join()!=='provider,requests'||!['openai','anthropic'].includes(x.provider)||
 !Number.isSafeInteger(x.requests)||x.requests<0||x.requests>10000000)return;
 return {provider:x.provider,activity:x.requests>0?'present':'none',source:'fixture'};
}
function envelope(signal,now=Date.now()){
 return {...signal,v:3,id:require('node:crypto').randomUUID(),sensor:1,registry:2,day:new Date(now).toISOString().slice(0,10)};
}
function inference(value,previous){
 if(typeof value!=='string'||!/^llamacpp:tokens_predicted_total [0-9]{1,15}$/.test(value))throw Error('Invalid dedicated counter');
 const current=Number(value.split(' ')[1]);
 return {current,signal:Number.isSafeInteger(previous)&&previous>=0&&current>previous?
 {service:'llama-cpp',source:'token_counter',kind:'inference',confidence:'observed'}:undefined};
}
module.exports={inference,identify,network,provider,envelope};
