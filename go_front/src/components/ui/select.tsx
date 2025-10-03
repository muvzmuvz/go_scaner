
import React from 'react'
export function Select({value,onValueChange,children}:{value:string,onValueChange:(v:string)=>void,children:React.ReactNode}){
  return <div>{children}</div>
}
export function SelectTrigger({children}:{children:React.ReactNode}){ return <div className='border rounded-xl px-3 py-2'>{children}</div> }
export function SelectValue({placeholder}:{placeholder?:string}){ return <span>{placeholder}</span> }
export function SelectContent({children}:{children:React.ReactNode}){ return <div className='mt-2 space-x-2'>{children}</div> }
export function SelectItem({value, children, onClick}:{value:string, children:React.ReactNode, onClick?:()=>void}){
  return <button type='button' className='px-3 py-1.5 border rounded-xl mr-1' onClick={onClick}>{children}</button>
}
