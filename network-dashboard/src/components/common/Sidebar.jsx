import { NavLink } from 'react-router-dom'
import { FiActivity, FiDatabase, FiAlertTriangle, FiSearch, FiClock, FiZap } from 'react-icons/fi'
import './Sidebar.css'

const menu = [
  { label: 'Operations', to: '/', icon: <FiActivity /> },
  { label: 'Data Collection', to: '/data-collection', icon: <FiDatabase /> },
  { label: 'Anomaly Detection (ML)', to: '/anomaly-detection', icon: <FiAlertTriangle /> },
  { label: 'Root Cause Analysis (AI)', to: '/root-cause', icon: <FiSearch /> },
  { label: 'Incident Prediction', to: '/incident-prediction', icon: <FiClock /> },
  { label: 'Auto-Suggestions', to: '/auto-suggestions', icon: <FiZap /> },
]

export default function Sidebar() {
  return (
    <aside className="sidebar">

      {/* ── NetVision AI Logo ── */}
      <div className="sidebar-brand">
        <div className="brand-icon">
          <div className="eye-ring" />
          <div className="eye-pupil" />
          <div className="eye-scan" />
        </div>
        <div className="brand-text">
          <span className="brand-label">Network Intelligence</span>
          <h1 className="brand-name">
            NetVision <span>AI</span>
          </h1>
        </div>
      </div>

      <nav className="sidebar-menu">
        {menu.map((item) => (
          <NavLink
            key={item.label}
            to={item.to}
            end={item.to === '/'}
            className={({ isActive }) =>
              isActive ? 'sidebar-link active' : 'sidebar-link'
            }
          >
            {item.icon}
            {item.label}
          </NavLink>
        ))}
      </nav>

    </aside>
  )
}