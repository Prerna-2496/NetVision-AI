import { Routes, Route } from 'react-router-dom'
import { ThemeProvider } from './context/ThemeContext'
import MainLayout from './layouts/MainLayout'
import Dashboard from './pages/Dashboard'
import DataCollection from './pages/DataCollection'
import AnomalyDetection from './pages/AnomalyDetection'
import RootCauseAnalysis from './pages/RootCauseAnalysis'
import IncidentPrediction from './pages/IncidentPrediction'
import AutoSuggestions from './pages/AutoSuggestions'
import './App.css'

function App() {
  return (
    <ThemeProvider>
      <Routes>
        <Route path="/" element={<MainLayout />}>
          <Route index element={<Dashboard />} />
          <Route path="data-collection" element={<DataCollection />} />
          <Route path="anomaly-detection" element={<AnomalyDetection />} />
          <Route path="root-cause" element={<RootCauseAnalysis />} />
          <Route path="incident-prediction" element={<IncidentPrediction />} />
          <Route path="auto-suggestions" element={<AutoSuggestions />} />
        </Route>
      </Routes>
    </ThemeProvider>
  )
}

export default App
