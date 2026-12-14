importScripts('registry.js','contract.js','deployment.js','identity.js','transport.js');
chrome.runtime.onMessage.addListener((message,sender,reply)=>{
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab ||
      sender.tab.incognito !== false || !Object.hasOwn(services,sender.origin)) return;
  if (message?.authorize === true) {
    identity().then(auth=>reply(Boolean(auth)),()=>reply(false));
    return true;
  }
  const event = {...message,service:services[sender.origin],v:1,sensor:1,registry:1,
    day:new Date().toISOString().slice(0,10),id:crypto.randomUUID()};
  if (valid(event,Object.values(services))) {
    deliver(event).then(()=>reply(),()=>reply());
    return true;
  }
});
