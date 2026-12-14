'use client'
import {useState,useEffect} from 'react'


type Sensor={reported:boolean,handle:string,hostname:string|null,module:string,day:string|null,revoked:boolean}
export function Fleet({items,revoke,labelSensor}:{labelSensor:(form:FormData)=>Promise<void>,items:Sensor[],revoke:(form:FormData)=>Promise<void>}){
 const [ready,setReady]=useState(false)
 useEffect(()=>setReady(true),[])
 const [query,search]=useState('')
 const [state,select]=useState('all')
 const [channel,choose]=useState('')
 const counts=new Map<string,number>()
 for(const k of items)if(k.hostname){
  const key=k.hostname.toLowerCase()
  counts.set(key,(counts.get(key)||0)+1)
 }
 const q=query.trim().toLowerCase()
 const visible=items.filter(k=>(!channel||k.module===channel)&&
  (state==='all'||(state==='unknown'?!k.hostname:state==='revoked'?k.revoked:!k.revoked))&&
  (!q||k.hostname?.toLowerCase().includes(q)||k.handle.slice(0,16).includes(q)))
 return <>
 <p>Native devices report their own hostname. Only use non-personal asset labels. Check the key prefix before revoking a sensor. Browser profiles and older agents may have no hostname.</p>
 <div className="flex flex-wrap gap-3 items-end my-5">
 <label className="grid gap-1 flex-1">Find a sensor<input type="search" disabled={!ready} autoComplete="off" value={query} onChange={e=>search(e.target.value)} placeholder="Hostname or key prefix"/></label>
 <label className="grid gap-1">Module<select value={channel} onChange={e=>choose(e.target.value)}><option value="">All modules</option>{Array.from(new Set(items.map(i=>i.module))).sort().map(m=><option key={m}>{m}</option>)}</select></label>
 <label className="grid gap-1">Status<select value={state} onChange={e=>select(e.target.value)}><option value="all">All statuses</option><option value="valid">Not revoked</option><option value="revoked">Revoked</option><option value="unknown">Missing hostname</option></select></label>
 <button className="primary" onClick={()=>{search('');select('all');choose('')}}>Reset</button></div>
 <p role="status">{visible.length} of {items.length} sensors</p>
 <div className="overflow-auto mt-3"><table><thead><tr>{['Hostname','Module','Key prefix','Last report (UTC)','Authorization'].map(x=><th key={x}>{x}</th>)}</tr></thead>
 <tbody>{visible.map(k=><tr key={k.handle}><td><strong>{k.hostname||'Unavailable'}</strong>{!k.reported&&!k.revoked&&<details><summary className="cursor-pointer text-teal-800">{k.hostname?'Edit manual name':'Set hostname'}</summary>
 <form action={labelSensor}><input type="hidden" name="id" value={k.handle}/><input aria-label="Short hostname" maxLength={63} name="name" defaultValue={k.hostname||''} autoComplete="off"/><button className="primary ml-2">Save</button></form></details>}{k.hostname&&counts.get(k.hostname.toLowerCase())!>1&&<small className="block text-amber-800">Shared name</small>}</td><td>{k.module}</td><td><code>{k.handle.slice(0,16)}</code></td><td>{k.day||'Unknown'}</td>
 <td>{k.revoked?'Revoked':<form action={revoke}><input type="hidden" name="id" value={k.handle}/><label><input required name="confirm" type="checkbox" value="yes"/> Confirm permanent revocation </label><button className="text-red-700 underline">Revoke</button></form>}</td></tr>)}</tbody></table></div>
 {!visible.length&&<p className="p-4">{items.length?'No matching sensors.':'No sensor has reported yet.'}</p>}
 </>
}
