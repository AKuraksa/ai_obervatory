const fs=require('node:fs'),audit=require('./runtime/audit.cjs');
const credentials=process.env.CREDENTIALS_DIRECTORY;
const read=name=>fs.readFileSync(credentials+'/'+name);
const keys=audit.loadInventory(JSON.parse(read('trust')),read('inventory').toString('utf8'));
const {server,counts}=audit({key:read('key'),cert:read('cert')},keys);
const totals=()=>console.log(JSON.stringify({aggregates:Object.fromEntries(counts)}));
process.on('SIGUSR1',totals);
server.listen(9443,'127.0.0.1');
