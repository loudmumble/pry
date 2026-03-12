import React, { Component, ErrorInfo, ReactNode } from 'react'
import { AlertTriangle, RotateCcw } from 'lucide-react'

interface Props {
  children: ReactNode
  tabName: string
}

interface State {
  hasError: boolean
  error: Error | null
}

export class TabErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    error: null,
  }

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error }
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error(`[${this.props.tabName}] Uncaught error:`, error, errorInfo)
  }

  private handleReset = () => {
    this.setState({ hasError: false, error: null })
  }

  public render() {
    if (this.state.hasError) {
      return (
        <div className="flex flex-col items-center justify-center h-full bg-burp-bg p-8 gap-4">
          <div className="flex items-center gap-2 text-burp-method-delete">
            <AlertTriangle size={24} />
            <h2 className="text-sm font-semibold">
              {this.props.tabName} encountered an error
            </h2>
          </div>
          <pre className="text-xs font-mono text-burp-text-muted bg-burp-sidebar border border-burp-border rounded p-4 max-w-lg overflow-auto max-h-32 w-full">
            {this.state.error?.message || 'Unknown error'}
          </pre>
          <button
            onClick={this.handleReset}
            className="burp-btn flex items-center gap-2 text-xs py-1.5"
          >
            <RotateCcw size={12} />
            Retry
          </button>
        </div>
      )
    }

    return this.props.children
  }
}
