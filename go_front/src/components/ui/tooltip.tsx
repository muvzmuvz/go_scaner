
import React, {useState} from 'react'
export function TooltipProvider({children}:{children:React.ReactNode}){return <>{children}</>}
export function Tooltip({children}:{children:React.ReactNode}){return <>{children}</>}
export function TooltipTrigger({asChild=false, children}:{asChild?:boolean, children:React.ReactNode}){return <>{children}</>}
export function TooltipContent({children}:{children:React.ReactNode}){return <div className='p-2 border rounded-xl bg-white shadow'>{children}</div>}
