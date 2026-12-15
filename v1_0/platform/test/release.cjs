// Run after packaging. The expected file digest must come from the release custodian.
const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict');
process.chdir(require('node:path').resolve(__dirname,'../dist/phase25'));
const hash=name=>crypto.createHash('sha256').update(fs.readFileSync(name)).digest('hex');
assert.equal(hash('lab-signing.pem'),process.argv[2]);
const key=fs.readFileSync('lab-signing.pem'),sig=fs.readFileSync('signature.bin'),sums=fs.readFileSync('SHA256SUMS');
assert(crypto.verify('sha256',sums,key,sig));
sig[0]^=1;
assert(!crypto.verify('sha256',sums,key,sig));
const files=['lab-signing.pem','signature.bin','SHA256SUMS'];
for(const line of sums.toString().trimEnd().split('\n')){
 const [,expected,name]=/^([0-9a-f]{64})  ([A-Za-z0-9_.-]+)$/.exec(line);
 assert.equal(hash(name),expected);
 files.push(name);
}
assert.deepEqual(files.sort(),fs.readdirSync('.').sort());
const manifest=JSON.parse(fs.readFileSync('release.json'));
assert.equal(manifest.version,'0.2.5');
for(const [f,digest] of Object.entries(manifest.files))assert.equal(hash(f),digest);
const entries=require('node:child_process').execFileSync('tar',['-tf','observatory-server.tar.gz'],{encoding:'utf8'}).split(/\r?\n/);
for(const f of ['platform/browser/observe.js','platform/windows/Providers.cs','platform/windows/Sessions.cs','docs/PHASE-2.4.1.md','docs/PHASE-2.3.1.md','platform/app/fleet.tsx','platform/ops/accept.cjs','docs/PHASE-2.3.md','platform/contract23.js','platform/registry.cjs','deployment/lab/accept23.sh','platform/windows/Evidence.cs','docs/PHASE-2.2.md','deployment/lab/verify-client.sh','platform/Dockerfile.dockerignore'])assert(entries.includes(f));
assert(!entries.some(f=>/(^|\/)(?:state|\.npm|\.git|node_modules|\.env|dist)(\/|$)|\.(key|pem|ticket|pfx|dump)$/.test(f)));
console.log('Verified release',files.length,'files, detached signature, tamper rejection and archive paths');
