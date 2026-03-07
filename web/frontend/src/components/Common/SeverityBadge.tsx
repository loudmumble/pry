import clsx from 'clsx'
import { AlertTriangle, AlertCircle, Info, Zap } from 'lucide-react'

interface Props {
  severity: string
  showIcon?: boolean
  className?: string
}

const severityConfig: Record<string, { color: string; icon: React.ReactNode; label: string }> = {
  critical: { color: 'text-red-400', icon: <Zap size={12} />, label: 'Critical' },
  high: { color: 'text-burp-severity-high', icon: <AlertTriangle size={12} />, label: 'High' },
  medium: { color: 'text-burp-severity-medium', icon: <AlertCircle size={12} />, label: 'Medium' },
  low: { color: 'text-burp-severity-low', icon: <Info size={12} />, label: 'Low' },
  info: { color: 'text-burp-severity-info', icon: <Info size={12} />, label: 'Info' },
  informational: { color: 'text-burp-severity-info', icon: <Info size={12} />, label: 'Info' },
}

export function SeverityBadge({ severity, showIcon = true, className }: Props) {
  const sev = (severity || 'info').toLowerCase()
  const config = severityConfig[sev] || severityConfig.info

  return (
    <span className={clsx('inline-flex items-center gap-1 text-xs font-semibold', config.color, className)}>
      {showIcon && config.icon}
      {config.label}
    </span>
  )
}
