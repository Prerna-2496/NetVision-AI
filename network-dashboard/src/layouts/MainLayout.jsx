import { Outlet } from 'react-router-dom'
import Sidebar from '../components/common/Sidebar'
import Navbar from '../components/common/Navbar'
import './MainLayout.css'

export default function MainLayout() {
  return (
    <div className="layout-shell">
      <Sidebar />
      <div className="layout-panel">
        <Navbar />
        <main className="layout-content">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
