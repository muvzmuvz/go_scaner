
import React from 'react'
export function Label({children, className='', htmlFor}:{children:React.ReactNode, className?:string, htmlFor?:string}){
  return <label htmlFor={htmlFor} className={`block text-xs uppercase tracking-wide text-slate-500 mb-1 ${className}`}>{children}</label>
}
