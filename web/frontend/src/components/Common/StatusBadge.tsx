import clsx from 'clsx'

interface Props {
  status: number
  className?: string
}

function getStatusColor(status: number): string {
  if (status === 0) return 'text-burp-text-muted'
  if (status >= 200 && status < 300) return 'text-burp-status-2xx'
  if (status >= 300 && status < 400) return 'text-burp-status-3xx'
  if (status >= 400 && status < 500) return 'text-burp-status-4xx'
  if (status >= 500) return 'text-burp-status-5xx'
  return 'text-burp-text-muted'
}

export function StatusBadge({ status, className }: Props) {
  if (!status) return <span className={clsx('text-burp-text-muted text-xs', className)}>—</span>

  return (
    <span className={clsx('font-mono text-xs font-semibold', getStatusColor(status), className)}>
      {status}
    </span>
  )
}
