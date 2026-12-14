import {Fleet} from './fleet'
import {cookies} from 'next/headers'
import {Activity,Layers,Boxes,FileStack,ShieldCheck,Grid2X2,Radio,ChartColumn,Settings,HeartPulse,LogOut,Orbit} from 'lucide-react'
import {Card} from '../components/card'
import {call,login,logout,revoke,labelSensor} from './access'
import {catalog} from './catalog'
import {inventory} from './catalog-files'
import {Package} from 'lucide-react'
const {modules,entries}=require('../registry.cjs')
const views=['Overview','AI Services','Applications','File Exposure','Permissions','Coverage','Sensors','Reports','Administration','Deployment Center','System Health']
const icons=[Activity,Layers,Boxes,FileStack,ShieldCheck,Grid2X2,Radio,ChartColumn,Settings,Package,HeartPulse]
type Row={day:string,module:string,service:string,kind:string,source:string,detail:string,size:string,state:string,confidence:string,n:number}
type Report={role:string,rows:Row[],totals:{active:number,known:number},keys:{reported:boolean,hostname:string|null,handle:string,module:string,day:string,revoked:boolean}[],history:{time:string,actor:string,action:string}[]}
function Table({head,rows}:{head:string[],rows:React.ReactNode[][]}){
 return <div className="overflow-auto"><table><thead><tr>{head.map(h=><th key={h}>{h}</th>)}</tr></thead><tbody>{rows.map((row,i)=><tr key={i}>{row.map((v,j)=><td key={j}>{v||'—'}</td>)}</tr>)}</tbody></table>{!rows.length&&<p className="py-6 text-center">No published observations match this view. Sparse cells may be hidden.</p>}</div>
}
function Brand(){return <div className="flex items-center gap-2 font-semibold text-lg"><Orbit size={30} color="#39c6aa"/> AI Observatory</div>}
const count=(rows:Row[],kind:string)=>rows.reduce((n,r)=>n+(r.kind===kind?r.n:0),0)
export default async function Page({searchParams}:{searchParams:Promise<Record<string,string>>}){
 const params=await searchParams
 const token=(await cookies()).get('obs')?.value
 const res=token?await call('/report',token):null
 if(!res?.ok)return <div className="min-h-screen grid place-items-center bg-[#102637] p-5"><Card className="max-w-md p-9"><Brand/><h1 className="mt-8">Sign in</h1><p>Use your administrator or read-only access key.</p><form action={login} className="grid gap-4 mt-6"><label>Access key<input name="key" type="password" autoComplete="current-password" required className="w-full mt-2"/></label><button className="primary">Open console</button></form>{(token||params.denied)&&<p role="alert">Access denied or reporting service unavailable.</p>}</Card></div>
 const report:Report=await res.json()
 const admin=report.role==='admin'
 const view=views.includes(params.view)?params.view:views[0]
 const days=params.days==='30'?30:7
 const dates=Array.from({length:days},(_,i)=>new Date(Date.now()-(days-1-i)*86400000).toISOString().slice(0,10))
 const analytic=['AI Services','Applications','File Exposure','Permissions','Reports'].includes(view)
 const dimensions:Record<string,(r:Row)=>string>={
  Service:r=>r.service,Category:r=>entries.find((x:any)=>x.id===r.service)?.category||'probe',
  Channel:r=>r.module,Evidence:r=>r.kind,Confidence:r=>r.confidence,
  File:r=>r.kind==='file'?r.detail:'',Size:r=>r.size,Permission:r=>r.kind==='permission'?r.detail:''
 }
 const period=report.rows.filter(r=>dates.includes(r.day))
 const rows=analytic?period.filter(r=>Object.entries(dimensions).every(([k,f])=>!params[k]||f(r)===params[k])):period
 const web=rows.filter(r=>r.module==='browser')
 const trend=dates.map(d=>({d,v:count(web.filter(r=>r.day===d),'visit'),i:count(web.filter(r=>r.day===d),'interaction')}))
 const max=Math.max(1,...trend.flatMap(x=>[x.v,x.i]))
 const services=Array.from(new Set(web.map(r=>r.service))).map(s=>{
 const group=web.filter(r=>r.service===s);return [s,count(group,'visit'),count(group,'interaction'),count(group,'file')] as const
 }).sort((a,b)=>b[2]-a[2])
 const filtered=rows.filter(r=>view==='Applications'?['windows','linux','darwin'].includes(r.module)&&r.kind!=='coverage':view==='Permissions'?r.kind==='permission':view==='File Exposure'?r.kind==='file':true)
 const last=report.rows[0]?.day
 return <><aside><div className="px-2 text-white"><Brand/></div><nav className="mt-7">{views.map((v,i)=>{const Icon=icons[i];return <a key={v} className={v===view?'selected':''} href={'/?view='+encodeURIComponent(v)+'&days='+days}><Icon size={17}/>{v}</a>})}</nav><form action={logout} className="mt-4 border-t border-slate-600 pt-3"><button><LogOut size={17}/>Sign out · {report.role}</button></form></aside>
 <main className="p-5 lg:p-10"><div className="mx-auto max-w-7xl grid gap-6">
 <header className="flex flex-wrap justify-between gap-4 items-center"><div><p className="text-xs tracking-widest font-semibold uppercase">Organization · Aggregate evidence</p><h1>{view}</h1></div>
 <div className="flex items-center gap-3"><small>UTC · Latest {last||'unavailable'}</small>{[7,30].map(n=><a key={n} className={days===n?'primary':'p-2'} href={'/?view='+encodeURIComponent(view)+'&days='+n}>{n} days</a>)}</div></header>
 {'minimum' in report&&report.minimum===5&&<p>Daily cells with fewer than five distinct sensor keys are suppressed. Empty results may include hidden observations.</p>}
 {analytic&&<Card><form method="get" className="flex flex-wrap gap-3 items-end">
 <input type="hidden" name="view" value={view}/><input type="hidden" name="days" value={days}/>
 {Object.entries(dimensions).map(([k,f])=><label key={k} className="grid gap-1">{k}<select name={k} defaultValue={params[k]||''}><option value="">All</option>{Array.from(new Set(period.map(f).filter(Boolean))).sort().map(v=><option key={v}>{v}</option>)}</select></label>)}
 <button className="primary">Apply filters</button><a className="underline p-2" href={'/?view='+encodeURIComponent(view)+'&days='+days}>Clear</a></form></Card>}
 {view==='Deployment Center'&&<Card><h2>Deployment Center · 0.2.4</h2>{admin?<><p>Lab only · unsigned MSI with detached checksums. Pin the release signer independently. Experimental browser templates use reserved hosts. Use the signed browser kit with your own endpoints. Only locally approved files are listed.</p>
 <p>Known keys including revocations: {report.totals.known}. Active in seven days: {report.totals.active}. See Sensors for authorization status.</p>
 <pre className="my-4 overflow-auto bg-slate-100 p-3">msiexec /i AIObservatory-x64.msi /qn</pre>
 <Table head={['Download','SHA-256']} rows={inventory().map(f=>[<a className="underline" key={f.name} href={'/download?file='+f.name}>{f.name}</a>,f.hash])}/></>:<p>Administrator access required.</p>}</Card>}
 {view==='Overview'&&<>
 <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{[['Visits',count(web,'visit'),'Visible documents'],['Send attempts',count(web,'interaction'),'Inferred from clicks'],['File attempts',count(web.filter(r=>r.state==='attempted'),'file'),'Completion unknown'],['Active sensors',report.totals.active,'Reporting keys · 7 days']].map(([label,n,sub])=><Card key={label}><p>{label}</p><div className="text-4xl font-semibold my-2 tabular-nums">{n}</div><small>{sub}</small></Card>)}</section>
 <Card><div className="flex justify-between"><h2>Browser activity</h2><p className="text-sm"><span className="text-teal-700">● Visits</span>　<span className="text-indigo-600">● Send attempts</span></p></div>
 <div className="flex items-end gap-1 h-48 border-b bg-[linear-gradient(#edf2f4_1px,transparent_1px)] bg-[length:100%_25%]">{trend.map(x=><div key={x.d} title={x.d+' · '+x.v+' visits · '+x.i+' interactions'} className="h-full flex-1 flex justify-center items-end gap-px"><div className="w-1/3 max-w-8 bg-teal-600 rounded-t" style={{height:95*x.v/max+'%'}}/><div className="w-1/3 max-w-8 bg-indigo-500 rounded-t" style={{height:95*x.i/max+'%'}}/></div>)}</div><div className="flex justify-between mt-2"><small>{dates[0]}</small><small>{dates.at(-1)}</small></div></Card>
 </>}
 {['Overview','AI Services'].includes(view)&&<Card><h2>Web services</h2><Table head={['Service','Visits','Send attempts','File signals']} rows={services.map(s=>[...s])}/></Card>}
 {['Applications','File Exposure','Permissions','Reports'].includes(view)&&<Card><h2>Daily observations</h2><p className="mb-4">{{Applications:'Presence samples and managed receipts do not measure usage.',Permissions:'A permission snapshot does not establish access. Review granted camera and microphone states.', 'File Exposure':'Picker and drop are distinct from an inferred attempt. Successful transfer cannot be verified.',Reports:'Counts are per evidence type. Do not sum across sources.'}[view]}</p>
 <Table head={['UTC day','Client','Service','Kind','Source','Category','Size','State','Confidence','Count']} rows={filtered.map(r=>[r.day,r.module,r.service,r.kind,r.source,r.detail,r.size,r.state,r.confidence,r.n])}/></Card>}
 {['Coverage','AI Services'].includes(view)&&<Card><h2>Observation channels</h2><p>Only published daily cells appear here. Missing evidence can also mean suppression. Keys represent installations, never people.</p>
 <Table head={['Channel','Version','Scope','Evidence','Latest UTC','Limit']} rows={modules.map((m:any)=>{
 const group=rows.filter(r=>r.kind!=='coverage'&&(r.module==='network'||r.module==='browser'?r.module:entries.find((e:any)=>e.id===r.service)?.category)===m.id)
 return [m.id,m.version,m.coverage,m.types,group[0]?.day||'Unavailable',m.limit]})}/></Card>}
 {view==='AI Services'&&<Card><h2>Evidence by source</h2><Table head={['Day','Service','Client','Evidence','Source','Confidence','Count']} rows={rows.filter(r=>r.kind!=='coverage').map(r=>[r.day,r.service,r.module,r.kind,r.source,r.confidence,r.n])}/></Card>}
 {view==='Coverage'&&<><Card><h2>Coverage matrix</h2><p className="mb-4">Capabilities describe the build. Fleet coverage is unknown without an independent device inventory.</p><Table head={['Target','Client','Evidence','Limit']} rows={catalog}/></Card><Card><h2>Probe results</h2><Table head={['Day','Channel','Status','Samples']} rows={rows.filter(r=>r.kind==='coverage').map(r=>[r.day,r.module,r.service,r.n])}/></Card></>}
 {view==='Sensors'&&<Card><h2>{report.totals.active} active in 7 days · {report.totals.known} known keys</h2>{params.error&&<p>{params.error==='label'?'Cannot save. Use a short hostname without a domain. Reported names cannot be overridden.':'Revocation failed. Check confirmation and access.'}</p>}{admin?<Fleet items={report.keys} revoke={revoke} labelSensor={labelSensor}/>:<p>Key details require administrator access.</p>}</Card>}
 {view==='Administration'&&<Card><h2>Recent administrative operations</h2>{admin?<Table head={['UTC','Role','Action']} rows={report.history.map(r=>[r.time,r.actor,r.action])}/>:<p>Administrator access required.</p>}</Card>}
 {view==='System Health'&&<Card><h2>Availability at request time</h2><Table head={['Component','Observation']} rows={[[ 'Management API','Responded'],['Database','Report query succeeded'],['Release','0.2.4 · laboratory'],['Ingestion','Check /ready from the sensor network'],['Certificate, CRL and backups','Not probed here · run server diagnostics'],['Enrollment','Isolated · no remote status'],['Most recent evidence',last]]}/></Card>}
 <div className="border-l-4 border-teal-600 pl-4"><p>Development environment · Synthetic data only. Counts represent observations, not people. Missing evidence does not establish inactivity.</p></div>
 </div></main></>
}
