chrome.runtime.onMessage.addListener((message,sender,reply)=>{
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab ||
      sender.tab.incognito !== false || !Object.hasOwn(services,sender.origin)) return;
  if (message?.authorize === true) {
    identity().then(auth=>reply(Boolean(auth)),()=>reply(false));
    return true;
  }
  if(['layout','overflow17to32','overflow33plus','observer','permission'].includes(message?.diagnostic)){
    diagnose(message.diagnostic);return;
  }
  const event = {...message,service:services[sender.origin],v:3,sensor:1,registry:2,
    day:new Date().toISOString().slice(0,10),id:crypto.randomUUID()};
  if (project(event,installScope,valid,Object.values(services),[])) {
    deliver(event).then(()=>reply(),()=>{diagnose('queue');reply()});
    return true;
  }
});
