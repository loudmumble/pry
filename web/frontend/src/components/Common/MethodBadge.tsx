import clsx from 'clsx'

interface Props {
  method: string
  className?: string
}

const methodColors: Record<string, string> = {
  GET: 'text-burp-method-get bg-blue-950/40',
  POST: 'text-burp-method-post bg-green-950/40',
  PUT: 'text-burp-method-put bg-yellow-950/40',
  DELETE: 'text-burp-method-delete bg-red-950/40',
  PATCH: 'text-burp-method-patch bg-purple-950/40',
  OPTIONS: 'text-gray-400 bg-gray-800/40',
  HEAD: 'text-gray-400 bg-gray-800/40',
  CONNECT: 'text-gray-400 bg-gray-800/40',
  TRACE: 'text-gray-400 bg-gray-800/40',
}

export function MethodBadge({ method, className }: Props) {
  const m = (method || '').toUpperCase()
  const color = methodColors[m] || 'text-gray-400 bg-gray-800/40'

  return (
    <span
      className={clsx(
        'inline-block px-1.5 py-0.5 rounded text-xs font-mono font-semibold tracking-wider min-w-[3.5rem] text-center',
        color,
        className
      )}
    >
      {m}
    </span>
  )
}
