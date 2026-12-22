import { Component } from 'react'
import type { ErrorInfo, ReactNode } from 'react'
import { IconAlert } from './ui'

interface State {
  error: Error | null
}

/**
 * Catches a render error in any view and shows a recoverable panel instead of
 * unmounting the whole console to a blank screen. The message is the real error;
 * nothing is hidden from the operator.
 */
export default class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // Kept in the console for the developer; the panel shows the message.
    console.error('view crashed', error, info.componentStack)
  }

  render() {
    const { error } = this.state
    if (!error) return this.props.children
    return (
      <div className="panel mx-auto mt-8 max-w-lg p-6 text-center">
        <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-sev-critical/30 bg-sev-critical/10 text-sev-critical">
          <IconAlert className="h-5 w-5" />
        </div>
        <p className="text-sm font-medium text-slate-200">This view failed to render</p>
        <p className="mono mt-2 break-words rounded-lg border border-line bg-ink-900 p-3 text-left text-[11px] text-slate-400">
          {error.message}
        </p>
        <button className="btn btn-primary mt-4" onClick={() => this.setState({ error: null })}>
          Try again
        </button>
      </div>
    )
  }
}
