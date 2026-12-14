// Emit a reviewable GPO entry. Do not edit the registry or overwrite existing lists.
const [channel,id,update]=process.argv.slice(2);
if(!['Chrome','Edge'].includes(channel)||!/^[a-p]{32}$/.test(id))throw Error('Expected Chrome|Edge and signed extension ID');
const url=new URL(update);
if(url.protocol!=='https:'||url.search||url.hash||url.username||url.password||url.href!==update)throw Error('Approved HTTPS update feed required');
const vendor=channel==='Chrome'?'Google\\Chrome':'Microsoft\\Edge';
console.log(JSON.stringify({key:'HKLM\\SOFTWARE\\Policies\\'+vendor+'\\ExtensionInstallForcelist',
 type:'REG_SZ',entry:id+';'+update},null,2));
