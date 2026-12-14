// Adapted from shadcn/ui (MIT). See THIRD_PARTY_NOTICES.
import type { ComponentProps } from 'react'
import {twMerge} from 'tailwind-merge'
export function Card({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="card" className={twMerge("rounded-xl border bg-white p-5 shadow-sm",className)} {...props} />
}
