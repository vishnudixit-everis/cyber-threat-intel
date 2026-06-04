import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuthStore } from './stores/authStore'
import MainLayout from './components/layout/MainLayout'
import LoginPage from './pages/LoginPage'
import DashboardPage from './pages/DashboardPage'
import ThreatFeedPage from './pages/ThreatFeedPage'
import ThreatDetailPage from './pages/ThreatDetailPage'
import IOCAnalysisPage from './pages/IOCAnalysisPage'
import CVEViewerPage from './pages/CVEViewerPage'
import AIChat from './pages/AIChatPage'
import ReportsPage from './pages/ReportsPage'
import IncidentsPage from './pages/IncidentsPage'
import SettingsPage from './pages/SettingsPage'

function PrivateRoute({ children }: { children: React.ReactNode }) {
  const isAuthenticated = useAuthStore((state) => state.isAuthenticated)
  
  if (!isAuthenticated) {
    return <Navigate to="/login" replace />
  }
  
  return <>{children}</>
}

function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      
      <Route
        path="/"
        element={
          <PrivateRoute>
            <MainLayout />
          </PrivateRoute>
        }
      >
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<DashboardPage />} />
        <Route path="threats" element={<ThreatFeedPage />} />
        <Route path="threats/:id" element={<ThreatDetailPage />} />
        <Route path="iocs" element={<IOCAnalysisPage />} />
        <Route path="cves" element={<CVEViewerPage />} />
        <Route path="chat" element={<AIChat />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  )
}

export default App
