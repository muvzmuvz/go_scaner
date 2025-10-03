
import React from 'react'
export function Input(p:React.InputHTMLAttributes<HTMLInputElement>){
  const cls='w-full border rounded-xl px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-black/20'
  return <input {...p} className={`${cls} ${p.className||''}`} />
}
