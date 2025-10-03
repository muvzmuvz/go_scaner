
import React from 'react'
type Props = React.ButtonHTMLAttributes<HTMLButtonElement> & {variant?:'default'|'secondary'|'outline'|'ghost'}
export function Button({className='', variant='default', ...p}:Props){
  const base='inline-flex items-center justify-center rounded-2xl text-sm font-medium px-3 py-2 transition border'
  const variants={
    default:'bg-black text-white border-black hover:opacity-90',
    secondary:'bg-slate-100 text-slate-900 border-slate-200 hover:bg-slate-200',
    outline:'bg-white text-slate-900 border-slate-200 hover:bg-slate-50',
    ghost:'bg-transparent border-transparent hover:bg-slate-50'
  } as const
  return <button {...p} className={`${base} ${variants[variant]} ${className}`}>{p.children}</button>
}
