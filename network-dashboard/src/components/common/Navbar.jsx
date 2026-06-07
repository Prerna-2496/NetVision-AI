import { FiMoon, FiSun } from 'react-icons/fi'
import { useTheme } from '../../context/ThemeContext'
import './Navbar.css'

export default function Navbar() {
  const { theme, toggleTheme } = useTheme()
  const isDark = theme === 'dark'

  return (
    <header className="navbar">
      <div className="navbar-title">
        <h2>Live Operations</h2>
        <p>Real-time network intelligence overview</p>
      </div>
      <div className="navbar-actions">
        <span className="navbar-chip">AI Live</span>
        <button type="button" className="theme-toggle" onClick={toggleTheme} aria-label="Toggle theme">
          {isDark ? <FiSun size={18} /> : <FiMoon size={18} />}
        </button>
        <div className="avatar">A</div>
      </div>
    </header>
  )
}
