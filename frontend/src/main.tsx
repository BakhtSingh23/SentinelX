import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, HashRouter } from 'react-router-dom'
import App from './App'
import { AuthProvider } from './state/auth'
import DemoBanner from './demo/DemoBanner'
import { DEMO_MODE, installDemoBackend } from './demo'
import './index.css'

installDemoBackend()

// The Pages build is static, so deep links have to resolve without a server rewrite.
const Router = DEMO_MODE ? HashRouter : BrowserRouter

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <Router>
      <AuthProvider>
        {DEMO_MODE ? <DemoBanner /> : null}
        <App />
      </AuthProvider>
    </Router>
  </React.StrictMode>,
)
