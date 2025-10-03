
import React from 'react'
export function Textarea(p:React.TextareaHTMLAttributes<HTMLTextAreaElement>){
  const cls='w-full border rounded-xl px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-black/20'
  return <textarea {...p} className={`${cls} ${p.className||''}`} />
}
