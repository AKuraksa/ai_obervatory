// Reviewed release data. No runtime rule downloads.
const entries=[
 ['chatgpt','OpenAI','assistant','chatgpt.com'],
 ['claude','Anthropic','assistant','claude.ai'],
 ['gemini','Google','assistant','gemini.google.com'],
 ['copilot','Microsoft','assistant','copilot.microsoft.com'],
 ['perplexity','Perplexity','assistant','www.perplexity.ai'],
 ['deepseek','DeepSeek','assistant','chat.deepseek.com']
].map(([id,vendor,category,host])=>({id,vendor,category,origin:'https://'+host,reference:'https://'+host,
 os:['Chromium'],evidence:['visit','interaction','permission','file','dns'],limit:'Reviewed forms and composer variants',status:'experimental'}));
for(const [id,vendor,pkg,repo] of [
 ['codex','OpenAI','@openai/codex','openai/codex'],['gemini-cli','Google','@google/gemini-cli','google-gemini/gemini-cli'],
 ['claude-code','Anthropic','@anthropic-ai/claude-code','anthropics/claude-code']
])entries.push({id,vendor,pkg,category:'cli',reference:'https://github.com/'+repo,os:['linux','windows','darwin'],evidence:['installed'],limit:'Known npm roots only',status:'experimental'});
for(const [id,extension] of Object.entries({'github-copilot':'GitHub.copilot',cline:'saoudrizwan.claude-dev',continue:'Continue.continue','roo-code':'RooVeterinaryInc.roo-cline'}))
 entries.push({id,extension,vendor:extension.split('.')[0],category:'ide',reference:'https://marketplace.visualstudio.com/items?itemName='+extension,os:['windows','linux','darwin'],evidence:['extension'],limit:'No activation evidence',status:'experimental'});
for(const [id,product,vendor] of [['ollama','ollama','Ollama'],['lmstudio','LM Studio','LM Studio'],['gpt4all','GPT4All','Nomic'],['cursor','Cursor','Anysphere'],['windsurf','Windsurf','Windsurf'],['chatgpt-desktop','ChatGPT','OpenAI'],['claude-desktop','Claude','Anthropic']])
 entries.push({id,product,vendor,category:['ollama','lmstudio','gpt4all'].includes(id)?'local':'desktop',reference:id==='ollama'?'https://github.com/ollama/ollama/blob/main/docs/linux.mdx':'docs/PHASE-2.2.md',os:id==='ollama'?['windows','linux','darwin']:['windows'],evidence:['installed','running'],limit:'Metadata can be forged',status:'experimental'});
for(const id of 'grok mistral-le-chat aider opencode amazon-q tabnine jetbrains-ai junie jan open-webui midjourney firefly elevenlabs suno runway'.split(' '))
 entries.push({id,status:'unsupported',evidence:[],limit:'No reviewed local indicator'});
entries.push({id:'llama-cpp',vendor:'ggml-org',category:'local',os:['linux'],status:'experimental',evidence:['inference'],limit:'Trusted counter increase only',reference:'https://github.com/ggml-org/llama.cpp/tree/master/tools/server'});
const origins=Object.fromEntries(entries.filter(x=>x.origin).map(x=>[x.origin,x.id]));
const modules=[
 ['browser','visit, click, file, permission','Exact origin, managed grant or local ticket','DOM and Permissions API','Composer drift'],
 ['desktop','installed, running','Local policy','Filtered CIM and uninstall metadata','No launch history'],
 ['ide','extension','Local policy','Approved manifests','No activation'],
 ['cli','installed','Local policy','Known npm manifests','No runtime attribution'],
 ['local','installed, running','Local policy','Product or approved binary','No inference'],
 ['network','dns','Dedicated ticket','Pre-filtered source summary','Background and cached lookups'],
 ['provider','aggregate availability','Fixture only','None','No live connector']
].map(([id,types,authorization,permissions,limit])=>({id,version:'0.2.5',types,authorization,permissions,limit,coverage:id==='provider'?'unsupported':'partial',diagnostic:'No remote probe',confidence:['desktop','local'].includes(id)?'observed / inferred':'source dependent'}));
module.exports={version:2,entries,origins,modules};
