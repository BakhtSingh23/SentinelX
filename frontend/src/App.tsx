import { Navigate, Route, Routes } from 'react-router-dom'
import ErrorBoundary from './components/ErrorBoundary'
import Layout from './components/Layout'
import { IconShield } from './components/ui'
import Alerts from './pages/Alerts'
import Attack from './pages/Attack'
import Detection from './pages/Detection'
import IncidentDetail from './pages/IncidentDetail'
import Incidents from './pages/Incidents'
import Intel from './pages/Intel'
import Login from './pages/Login'
import Overview from './pages/Overview'
import { useAuth } from './state/auth'
import { StreamProvider } from './state/stream'

export default function App() {
  const { user, ready } = useAuth()

  if (!ready) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-ink-950">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-accent/30 bg-accent/10 text-accent">
          <IconShield className="h-5 w-5" />
        </div>
        <p className="text-xs uppercase tracking-[0.18em] text-slate-500">Verifying session</p>
      </div>
    )
  }

  if (!user) return <Login />

  return (
    <StreamProvider enabled>
      <ErrorBoundary>
        <Routes>
        <Route element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="incidents" element={<Incidents />} />
          <Route path="incidents/:incidentId" element={<IncidentDetail />} />
          <Route path="attack" element={<Attack />} />
          <Route path="intel" element={<Intel />} />
          <Route path="detection" element={<Detection />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
        </Routes>
      </ErrorBoundary>
    </StreamProvider>
  )
}
