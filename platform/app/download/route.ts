import {cookies} from 'next/headers'
import {call} from '../access'
import {approved} from '../catalog-files'
export async function GET(req:Request){
 const res=await call('/report',(await cookies()).get('obs')?.value||'')
 if(!res?.ok||(await res.json()).role!=='admin')return new Response(null,{status:403})
 const name=new URL(req.url).searchParams.get('file')||''
 const file=approved(name)
 if(!file)return new Response(null,{status:404})
 return new Response(new Uint8Array(file.body),{headers:{'Content-Disposition':'attachment; filename="'+name+'"','Content-Type':'application/octet-stream','Cache-Control':'private, no-store'}})
}
