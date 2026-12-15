function authorizationChanged(changes,area){
 return area==='managed'||(area==='local'&&Object.hasOwn(changes,'disabled'));
}
const health=Object.create(null);
function diagnose(category){
 if(!['transport','queue','enrollment','layout','overflow17to32','overflow33plus','observer','permission'].includes(category))return;
 health[category]=Math.min(999,(health[category]||0)+1);
 if(health[category]===1)console.warn('Observatory diagnostic',category);
}
chrome.runtime.onMessage.addListener((message,sender,reply)=>{
 if(sender.url===chrome.runtime.getURL('status.html')&&message?.status===true)reply(health);
});
