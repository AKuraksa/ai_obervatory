import fs from 'node:fs'
import {createHash} from 'node:crypto'
const files=['infrastructure-0.2.4.tar.gz','Fleet.ps1','Publisher.ps1','lab-tests.zip','unix-0.2.4.tar.gz','browser-0.2.4.zip','AIObservatory-x64.msi','Chrome.zip','Edge.zip','Brave.zip','Firefox.zip','policies.zip','root.pem','anchor','deployment.md','SHA256SUMS','signature.bin','release.json','lab-signing.pem','sbom.cdx.json','Diagnose.ps1','Provision.ps1','lab-client.ps1','remove-client.ps1']
export function approved(name:string){
 if(!files.includes(name))return
 try{
  const path='/catalog/'+name
  if(!fs.lstatSync(path).isFile())return
  const body=fs.readFileSync(path)
  const hash=createHash('sha256').update(body).digest('hex')
  if(!fs.readFileSync('/catalog/approved','utf8').split('\n').includes(hash+'  '+name))return
  return {body,hash}
 }catch{return}
}
export function inventory(){return files.flatMap(name=>{const f=approved(name);return f?[{name,hash:f.hash}]:[]})}
