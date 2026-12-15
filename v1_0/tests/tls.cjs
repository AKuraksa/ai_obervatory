const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {execFileSync} = require('node:child_process');
module.exports = function certificates(crlPort) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'obs-tls-'));
  const run = (...args) => execFileSync(process.env.OPENSSL || 'openssl',args,{cwd:dir,stdio:'pipe',windowsHide:true});
  const read = f => fs.readFileSync(path.join(dir,f));
  try {
    fs.writeFileSync(path.join(dir,'lab.cnf'),'[req]\ndistinguished_name=dn\n[dn]\n');
    const pair = name => {
      run('req','-config','lab.cnf','-new','-newkey','rsa:2048','-noenc','-keyout',name+'.key',
        '-subj','/CN='+name,'-out',name+'.csr');
      fs.writeFileSync(path.join(dir,'ext'),name.startsWith('sensor') ? 'extendedKeyUsage=clientAuth' :
        'subjectAltName=IP:'+(name==='wrong'?'127.0.0.2':'127.0.0.1')+'\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment');
      if(crlPort && name==='server'){
        if(!Number.isInteger(crlPort)||crlPort<1||crlPort>65535)throw Error('Invalid loopback port');
        fs.appendFileSync(path.join(dir,'ext'),'\ncrlDistributionPoints=URI:http://127.0.0.1:'+crlPort+'/lab.crl\n');
      }
      run('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial',
        ...(name==='expired'?['-not_before','20200101000000Z','-not_after','20200102000000Z']:['-days','1']),'-extfile','ext','-out',name+'.pem');
      return {cert:read(name+'.pem'),key:read(name+'.key')};
    };
    run('req','-config','lab.cnf','-x509','-newkey','rsa:2048','-noenc','-keyout','ca.key',
      '-subj','/CN=EphemeralLab','-days','1','-addext','basicConstraints=critical,CA:TRUE',
      '-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash','-out','ca.pem');
    let crl;
    if(crlPort){
      fs.writeFileSync(path.join(dir,'index.txt'),'');
      fs.writeFileSync(path.join(dir,'crl.cnf'),'[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index.txt\ncertificate=ca.pem\nprivate_key=ca.key\ndefault_md=sha256\ndefault_crl_days=1\ncrl_extensions=ext\n[ext]\nauthorityKeyIdentifier=keyid:always\n');
      run('ca','-config','crl.cnf','-gencrl','-out','list.pem');
      run('crl','-in','list.pem','-outform','DER','-out','list.der');
      crl=read('list.der');
    }
    return {crl,ca:read('ca.pem'),server:pair('server'),client:pair('sensor1'),other:pair('sensor2'),
      wrong:pair('wrong'),expired:pair('expired')};
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
};
