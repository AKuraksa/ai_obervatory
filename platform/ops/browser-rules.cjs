const fs=require('node:fs'),path=require('node:path');
module.exports=function rules(m,read,write,replace,fixture){
 const {origins}=require('../registry.cjs');
 const cs=m.content_scripts[0];
 cs.matches=Object.keys(origins).map(o=>o+'/*');
 cs.js.splice(-1,0,'perplexity.js','deepseek.js','browser23.js');
 write('registry.js','const services=Object.freeze('+JSON.stringify(origins)+');const adapters=new Map();');
 write('perplexity.js',`adapters.set('perplexity',{editor:'#ask-input[contenteditable=true]',send:'button[aria-label="Submit"]'});`);
 write('deepseek.js',`adapters.set('deepseek',{editor:'textarea#chat-input',send:'button[type="submit"]'});`);
 for(const f of ['browser23.js','contract23.js'])write(f,fs.readFileSync(path.join(__dirname,'..',f),'utf8'));
 replace('worker.js',"'contract.js'","'contract.js','contract23.js'");
 replace('worker.js','v:1,sensor:1,registry:1','v:3,sensor:1,registry:2');
 replace('worker.js','valid(event,Object.values(services))',"project(event,installScope,valid,Object.values(services),[])");
 write('observe.js',read('observe.js').replace(/  function metadata[\s\S]*?  function observe\(e\) \{/, `
  const selections=new WeakMap();
  const handled=new WeakSet();
  function files(list,source){for(const event of batch(list,source))emit(event)}
  function observe(e) {
    if(handled.has(e)||stop.signal.aborted)return;
    handled.add(e);`));
 replace('observe.js',"files(e.target.files,'picker');",`{
    const current=batch(e.target.files,'picker');
    const before=selections.get(e.target);
    if(!current.length&&before)for(const item of before)emit({...item,state:'removed'});
    selections.set(e.target,current);
    current.forEach(emit);
   }`);
 replace('observe.js',"'notifications']","'notifications','clipboard-read','clipboard-write']");
 replace('observe.js','} catch {}\n        const unknown',"} catch (error) {if(error instanceof TypeError)state='unsupported'}\n        const unknown");
 replace('observe.js',"state === 'unknown'","state === 'unknown'||state==='unsupported'");
 replace('observe.js',"    for (const capability",`    if(!Array.from(document.forms).some(f=>f.querySelector(adapter.editor)&&f.querySelector(adapter.send)))
      emit({kind:'coverage',source:'form',confidence:'unknown'});
    for (const capability`);
 replace('observe.js',"e.type === 'click' &&","e.type === 'click' && !e.target.closest('[disabled],[aria-disabled=true]') &&");
 replace('observe.js',"  const selections=new WeakMap();",`  let selections=new WeakMap();
  // Same-document navigation may reuse a form. Never inspect a URL or count a route change as a visit.
  window.navigation?.addEventListener('currententrychange',()=>{selections=new WeakMap()},{signal:stop.signal});`);
 m.permissions.push('alarms');
 write('outbox.js',fs.readFileSync(path.join(__dirname,'../outbox.js'),'utf8'));
 replace('worker.js',"'transport.js'","'transport.js','outbox.js'");
 replace('transport.js','async function deliver(event)','async function sendOnce(event,owner,epoch)');
 replace('transport.js','if (!auth || job.signal.aborted)','if (!auth || auth.id!==owner || job.signal.aborted)');
 replace('transport.js','if (job.signal.aborted) return;', 'if (job.signal.aborted || generation!==epoch) return;');
 replace('transport.js','return;\n      } catch','return response.status===204;\n      } catch');
 replace('transport.js','pending.size >= 16','pending.size >= 48');
 replace('transport.js','attempt*1000','attempt*1000+Math.random()*500');
 m.action={default_popup:'status.html'};
 write('status.html','<!doctype html><title>AI Observatory</title><h2>AI Observatory 0.2.4</h2><p id="status">Checking local authorization</p><script src="deployment.js"></script><script src="identity.js"></script><script src="status.js"></script>');
 write('status.js',`identity().then(x=>document.querySelector('p').textContent=x?'Local grant valid. Delivery and adapter coverage unknown.':'Inactive or enrollment pending. Check policy.').catch(()=>document.querySelector('p').textContent='Local check failed');`);
};
