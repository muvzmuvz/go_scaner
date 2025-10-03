
import React, {useState, createContext, useContext} from 'react'
const Ctx = createContext<any>(null)
export function Tabs({value, onValueChange, children}:{value:string,onValueChange:(v:string)=>void,children:React.ReactNode}){
  return <Ctx.Provider value={{value,onValueChange}}>{children}</Ctx.Provider>
}
export function TabsList({children, className=''}:{children:React.ReactNode,className?:string}){
  return <div className={`flex rounded-xl border p-1 bg-slate-50 ${className}`}>{children}</div>
}
export function TabsTrigger({value, children}:{value:string,children:React.ReactNode}){
  const ctx=useContext(Ctx); const active = ctx.value===value
  return <button onClick={()=>ctx.onValueChange(value)} className={`px-3 py-1.5 text-sm rounded-lg border ${active?'bg-white':'bg-transparent'} `}>{children}</button>
}
export function TabsContent({value, children, className=''}:{value:string,children:React.ReactNode,className?:string}){
  const ctx=useContext(Ctx); if(ctx.value!==value) return null; return <div className={className}>{children}</div>
}
