import './Analytics.css'
import SystemStatus from '../components/status/SystemStatus'

export default function Analytics() {

  return (
    <section className="page-panel">
      <h1>Analytics</h1>
      <p>
        Detailed traffic patterns, threat intelligence, and behavioral analytics will appear here.
        This page is ready to expand as you wire in new telemetry sources.
      </p>
      <div style={{ marginTop: '24px' }}>
        <SystemStatus />
      </div>
    </section>
  )
}
