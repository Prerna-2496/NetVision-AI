import { useState, useEffect } from 'react'
import './FeaturePages.css'

export default function AnomalyDetection() {
  const [anomalies, setAnomalies] = useState([])

  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const response = await fetch('http://localhost:5000/packets')
        const data = await response.json()
        if (!data || data.length === 0) return

        const detected = []

        // Anomaly 1: Check for blocked packets
        const blocked = data.filter(p => p.status === 'BLOCKED')
        if (blocked.length > 0) {
          detected.push({
            title: 'Blocked Traffic Detected',
            detail: `${blocked.length} packets blocked from ${blocked[0]?.dest_ip}`,
            severity: blocked.length > 5 ? 'High' : 'Medium',
            category: 'Security',
            time: 'Just now'
          })
        }

        // Anomaly 2: Check for large packets
        const largePackets = data.filter(p => p.bytes > 5000)
        if (largePackets.length > 0) {
          detected.push({
            title: 'Large Packet Burst',
            detail: `${largePackets.length} packets over 5KB detected`,
            severity: 'Medium',
            category: 'Traffic',
            time: '1 min ago'
          })
        }

        // Anomaly 3: Check for DNS queries
        const dnsPackets = data.filter(p => p.service === 'DNS')
        if (dnsPackets.length > 3) {
          detected.push({
            title: 'High DNS Query Rate',
            detail: `${dnsPackets.length} DNS queries detected`,
            severity: 'Low',
            category: 'DNS',
            time: '2 min ago'
          })
        }

        // Anomaly 4: Check unique destinations
        const uniqueIPs = new Set(data.map(p => p.dest_ip)).size
        if (uniqueIPs > 5) {
          detected.push({
            title: 'Multiple Destinations',
            detail: `Traffic flowing to ${uniqueIPs} unique IPs`,
            severity: 'Low',
            category: 'Network',
            time: '3 min ago'
          })
        }

        setAnomalies(detected.length > 0 ? detected : [{
          title: 'No Anomalies Detected',
          detail: 'Network traffic looks normal',
          severity: 'Low',
          category: 'System',
          time: 'Just now'
        }])

      } catch (err) {
        console.log('Waiting for firewall...')
      }
    }, 2000)
    return () => clearInterval(interval)
  }, [])

  return (
    <section className="page-panel feature-page">
      <h1>Anomaly Detection (ML)</h1>
      <p>Real-time anomalies detected from your live firewall traffic.</p>

      <div className="alert-list">
        {anomalies.length === 0 && (
          <p style={{padding: '1rem', color: '#888'}}>
            Analyzing traffic...
          </p>
        )}
        {anomalies.map((anomaly, index) => (
          <article key={index} className="alert-card">
            <div className="alert-header">
              <div>
                <h2>{anomaly.title}</h2>
                <p>{anomaly.detail}</p>
              </div>
              <span className={`severity-pill ${anomaly.severity.toLowerCase()}`}>
                {anomaly.severity}
              </span>
            </div>
            <div className="alert-meta">
              <span>{anomaly.category} anomaly</span>
              <span>{anomaly.time}</span>
            </div>
          </article>
        ))}
      </div>
    </section>
  )
}