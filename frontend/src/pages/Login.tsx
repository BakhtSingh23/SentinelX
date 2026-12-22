import { useState } from 'react'
import { ApiError } from '../lib/api'
import { useAuth } from '../state/auth'
import { IconLock, IconShield } from '../components/ui'

export default function Login() {
  const { login } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(username.trim(), password)
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.status === 429 ? 'Too many failed attempts. Wait a few minutes and try again.' : err.detail)
      } else {
        setError('Could not reach the API. Is the backend running?')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid-noise flex min-h-screen items-center justify-center bg-ink-950 px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-accent/30 bg-accent/10 text-accent shadow-glow">
            <IconShield className="h-6 w-6" />
          </div>
          <div className="text-center">
            <h1 className="text-lg font-semibold tracking-tight text-white">SentinelX</h1>
            <p className="text-[11px] uppercase tracking-[0.2em] text-slate-500">Network defence console</p>
          </div>
        </div>

        <form onSubmit={submit} className="panel space-y-4 p-5">
          <div className="space-y-1.5">
            <label className="label" htmlFor="username">
              Username
            </label>
            <input
              id="username"
              className="input"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="analyst"
              required
            />
          </div>
          <div className="space-y-1.5">
            <label className="label" htmlFor="password">
              Password
            </label>
            <input
              id="password"
              className="input"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              required
            />
          </div>

          {error ? (
            <p className="rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
              {error}
            </p>
          ) : null}

          <button type="submit" className="btn btn-primary w-full" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>

          <p className="flex items-center gap-1.5 text-[11px] leading-relaxed text-slate-500">
            <IconLock className="h-3.5 w-3.5 shrink-0" />
            Seeded accounts are admin and analyst. Change both passwords in .env before exposing this instance.
          </p>
        </form>

        <p className="mt-6 text-center text-[10px] uppercase tracking-[0.16em] text-slate-600">
          isolated lab · internal network only
        </p>
      </div>
    </div>
  )
}
