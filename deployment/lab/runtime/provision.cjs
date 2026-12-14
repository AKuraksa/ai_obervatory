// Isolated lab authority. Never install this signer or its private key in a sensor.
const {generateKeyPairSync,createPublicKey,createHash,sign,verify,randomBytes}=require('node:crypto');
const fs=require('node:fs'),path=require('node:path');
module.exports=function authority(){
  const issuer=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const anchor=issuer.publicKey.export({format:'der',type:'spki'}).toString('base64');
  const keys=new Map();
  function members() {
    return Array.from(keys.values(),key=>key.export({type:'spki',format:'der'}).toString('base64')).sort();
  }
  // The trusted deployment channel pins the current list independently of its signature.
  function trust() {
    return {publicPem:issuer.publicKey.export({format:'pem',type:'spki'}),
      inventoryHash:createHash('sha256').update(JSON.stringify(members())).digest('hex')};
  }
  function snapshot() {
    const entries=members();
    const payload=JSON.stringify(entries);
    const signature=sign('sha256',Buffer.from('obs-inventory-v1|'+payload),
      {key:issuer.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
    return JSON.stringify({entries,signature});
  }
  function assemble(directory){
    const target=path.join(directory,'sensor');
    fs.cpSync(path.resolve('sensor'),target,{recursive:true,errorOnExist:true,force:false});
    fs.writeFileSync(path.join(target,'deployment.js'),'const localAuthority = '+JSON.stringify(anchor)+';\n');
    return target;
  }
  async function provision(channel,scope='fleet'){
    if (!['fleet','profile','local'].includes(scope)) throw Error('Unsupported deployment scope');
    const challenge=randomBytes(32).toString('base64');
    const proof=await channel.prove(challenge);
    const der=Buffer.from(proof.spki);
    const key=createPublicKey({key:der,format:'der',type:'spki'});
    if (key.asymmetricKeyDetails?.namedCurve!=='prime256v1' ||
        !verify('sha256',Buffer.from('obs-proof-v1|'+challenge),{key,dsaEncoding:'ieee-p1363'},Buffer.from(proof.signature)))
      throw Error('Proof rejected');
    const id=createHash('sha256').update(der).digest('hex');
    const grant=sign('sha256',Buffer.from('obs-enroll-v1|'+scope+'|'+id),
      {key:issuer.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
    await channel.install({scope,grant,id});
    keys.set(id,key);
    return id;
  }
  return {assemble,provision,keys,snapshot,trust,
    policy:{Enabled:true,Scope:'fleet',Authority:anchor}};
};
