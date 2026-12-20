import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Tooltip,
  Legend,
  Filler,
} from 'chart.js'
import { Routes, Route, Navigate } from 'react-router-dom'
import Layout from './components/Layout'
import { InspektorProvider } from './context/InspektorContext'
import { ScopeProvider } from './context/ScopeContext'
import Dashboard from './pages/Dashboard'
import Search from './pages/Search'
import Attackers from './pages/Attackers'
import AttackerProfile from './pages/AttackerProfile'
import Campaign from './pages/Campaign'
import Campaigns from './pages/Campaigns'
import Skills from './pages/Skills'
import Sensors from './pages/Sensors'
import Alerts from './pages/Alerts'
import Inspektor from './pages/Inspektor'
import Rules from './pages/Rules'

ChartJS.register(
  CategoryScale, LinearScale, PointElement,
  LineElement, BarElement, ArcElement, Tooltip, Legend, Filler
)


export default function App() {
  return (
    <ScopeProvider>
      <InspektorProvider>
        <Layout>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/alerts/rules" element={<Rules />} />
            <Route path="/attackers" element={<Attackers view="list" />} />
            <Route path="/attackers/map" element={<Attackers view="map" />} />
            <Route path="/attackers/insights" element={<Attackers view="insights" />} />
            <Route path="/attackers/:ip" element={<AttackerProfile />} />
            <Route path="/campaigns" element={<Campaigns />} />
            <Route path="/campaigns/:id" element={<Campaign />} />
            <Route path="/search" element={<Search />} />
            <Route path="/inspektor" element={<Inspektor />} />
            <Route path="/skills" element={<Skills />} />
            <Route path="/skills/:name" element={<Skills />} />
            <Route path="/sensors" element={<Sensors />} />
            <Route path="/rules" element={<Navigate to="/alerts/rules" replace />} />
            <Route path="/threats" element={<Navigate to="/attackers" replace />} />
            <Route path="/map" element={<Navigate to="/attackers/map" replace />} />
            <Route path="/stats/attackers" element={<Navigate to="/attackers/insights" replace />} />
            <Route path="/stats/activity" element={<Navigate to="/" replace />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Layout>
      </InspektorProvider>
    </ScopeProvider>
  )
}
