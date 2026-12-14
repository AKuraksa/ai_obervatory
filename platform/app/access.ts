import {cookies} from 'next/headers'
import {redirect} from 'next/navigation'
export async function call(path:string,token:string,post=false,label?:string){
 if(!/^[a-f0-9]{64}$/.test(token)||!/^\/(report|(?:label|revoke)\/[a-f0-9]{64})$/.test(path))return null
 try{return await fetch((process.env.MANAGEMENT_URL||'http://127.0.0.1:9081')+path,{
  method:post?'POST':'GET',headers:{...(label?{'X-Inventory-Name':label}:{}),Authorization:'Bearer '+token},cache:'no-store',redirect:'error',signal:AbortSignal.timeout(6000)
 })}catch{return null}
}
export async function login(form:FormData){
 'use server'
 const key=String(form.get('key'))
 if(!(await call('/report',key))?.ok)redirect('/?denied=1')
 ;(await cookies()).set('obs',key,{httpOnly:true,sameSite:'strict',secure:true,path:'/',maxAge:1800})
 redirect('/')
}
export async function logout(){'use server';(await cookies()).delete('obs');redirect('/')}
export async function revoke(form:FormData){
 'use server'
 const id=String(form.get('id'))
 if(form.get('confirm')!=='yes'||!/^[a-f0-9]{64}$/.test(id))redirect('/?view=Sensors&error=1')
 const r=await call('/revoke/'+id,(await cookies()).get('obs')?.value||'',true)
 redirect('/?view=Sensors'+(r?.ok?'':'&error=1'))
}

export async function labelSensor(form:FormData){
 'use server'
 const id=String(form.get('id')),name=String(form.get('name')??'').trim()
 if(!/^[a-f0-9]{64}$/.test(id)||name&&!/^(?=.*[a-zA-Z])[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(name))redirect('/?view=Sensors&error=label')
 const r=await call('/label/'+id,(await cookies()).get('obs')?.value||'',true,name||'-')
 redirect('/?view=Sensors'+(r?.ok?'':'&error=label'))
}
