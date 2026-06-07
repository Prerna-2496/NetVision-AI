import { useState, useEffect } from 'react'
import './FeaturePages.css'

export default function DataCollection() {
  const [packets, setPackets] = useState([])
  const [metrics, setMetrics] = useState({
    totalPackets: 0,
    blockedPackets: 0,
    avgBytes: 0,
  })

  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const response = await fetch('http://localhost:5000/packets')
        const data = await response.json()
        if (!data || data.length === 0) return

        const total = data.length
        const blocked = data.filter(p => p.status === 'BLOCKED').length
        const avgBytes = Math.round(
          data.reduce((sum, p) => sum + (p.bytes || 0), 0) / total
        )

        setMetrics({ totalPackets: total, blockedPackets: blocked, avgBytes })
        setPackets(data.slice(-10).reverse())
      } catch (err) {
        console.log('Waiting for firewall...')
      }
    }, 1000)
    return () => clearInterval(interval)
  }, [])

  return (
    <section className="page-panel feature-page">
      <h1>Data Collection</h1>
      <p>Live network telemetry from your C++ firewall engine.</p>

      <div className="metric-grid">
        <article className="metric-card">
          <span>Total Packets</span>
          <strong>{metrics.totalPackets}</strong>
        </article>
        <article className="metric-card">
          <span>Blocked Packets</span>
          <strong>{metrics.blockedPackets}</strong>
        </article>
        <article className="metric-card">
          <span>Avg Packet Size</span>
          <strong>{metrics.avgBytes} bytes</strong>
        </article>
      </div>

      <section className="log-feed">
        <div className="section-header">
          <h2>Live Packet Stream</h2>
          <span>Real-time from firewall</span>
        </div>
        <div className="log-list">
          {packets.length === 0 && (
            <p style={{padding: '1rem', color: '#888'}}>
              Waiting for firewall data...
            </p>
          )}
          {packets.map((pkt, idx) => (
            <div key={idx} className={`log-item ${pkt.status === 'BLOCKED' ? 'error' : 'request'}`}>
              <div>
                <strong>{pkt.status === 'BLOCKED' ? 'BLOCKED' : 'ALLOWED'}</strong>
                <p>
                  {pkt.src_ip} → {pkt.dest_ip}:{pkt.port} ({pkt.service})
                  {pkt.app_type ? ` | App: ${pkt.app_type}` : ''}
                </p>
              </div>
              <span>{pkt.bytes} bytes</span>
            </div>
          ))}
        </div>
      </section>
    </section>
  )
}