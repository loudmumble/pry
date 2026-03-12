import { X, AlertTriangle, AlertCircle, Info, CheckCircle } from 'lucide-react'
import clsx from 'clsx'
import { useToastStore, Toast } from '../../store/toastStore'

const levelConfig: Record<Toast['level'], { icon: React.ReactNode; border: string; text: string; bg: string }> = {
  error: {
    icon: <AlertTriangle size={14} />,
    border: 'border-red-700',
    text: 'text-red-300',
    bg: 'bg-red-950/80',
  },
  warn: {
    icon: <AlertCircle size={14} />,
    border: 'border-yellow-700',
    text: 'text-yellow-300',
    bg: 'bg-yellow-950/80',
  },
  info: {
    icon: <Info size={14} />,
    border: 'border-blue-700',
    text: 'text-blue-300',
    bg: 'bg-blue-950/80',
  },
  success: {
    icon: <CheckCircle size={14} />,
    border: 'border-green-700',
    text: 'text-green-300',
    bg: 'bg-green-950/80',
  },
}

export function ToastContainer() {
  const { toasts, removeToast } = useToastStore()

  if (toasts.length === 0) return null

  return (
    <div className="fixed bottom-8 right-4 z-[200] flex flex-col gap-2 max-w-sm">
      {toasts.map((toast) => {
        const config = levelConfig[toast.level]
        return (
          <div
            key={toast.id}
            className={clsx(
              'flex items-start gap-2 px-3 py-2.5 rounded border shadow-lg backdrop-blur-sm animate-slide-in',
              config.bg,
              config.border
            )}
          >
            <span className={clsx('mt-0.5 shrink-0', config.text)}>{config.icon}</span>
            <p className={clsx('text-xs leading-relaxed flex-1', config.text)}>{toast.message}</p>
            <button
              onClick={() => removeToast(toast.id)}
              className="text-burp-text-muted hover:text-burp-text shrink-0 mt-0.5"
            >
              <X size={12} />
            </button>
          </div>
        )
      })}
    </div>
  )
}
