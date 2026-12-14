const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const sbom=require('../sbom.cdx.json');
const manifest=require('../sensor/manifest.json');
const versions=Object.fromEntries(sbom.components.map(c=>[c.name,c.version]));
const pw=process.env.PW_MODULE || path.dirname(require.resolve('playwright-core/package.json'));
assert.equal(sbom.metadata.component.version,manifest.version);
assert.equal(versions['Node.js'],process.versions.node);
assert.equal(versions['playwright-core'],require(path.join(pw,'package.json')).version);
assert.equal(versions['Chrome for Testing'],require(path.join(pw,'browsers.json')).browsers.find(b=>b.name==='chromium').browserVersion);
assert.equal(versions['OpenSSL CLI'],require('node:child_process').execFileSync(process.env.OPENSSL || 'openssl',['version'],{encoding:'utf8'}).split(' ')[1]);
for(const dir of ['.','sensor','tests']) {
  assert(!fs.existsSync(path.join(dir,'package.json')));
  for(const name of fs.readdirSync(dir).filter(n=>/\.c?js$/.test(n))){
    const text=fs.readFileSync(path.join(dir,name),'utf8');
    assert(!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(text));
    for(const [,mod] of text.matchAll(/require\(['"]([^'"]+)['"]\)/g))
      assert(mod.startsWith('node:') || mod.startsWith('.'));
  }
}
console.log('PASS direct tool versions, manifest and static dependency boundary');
