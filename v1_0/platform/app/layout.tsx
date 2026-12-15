import './style.css'
export const metadata={title:'AI Observatory',description:'Aggregate AI evidence for managed environments'}
export default function Layout({children}:{children:React.ReactNode}){
 return <html lang="en"><body>{children}</body></html>
}
