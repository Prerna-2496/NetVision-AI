import { useState, useEffect } from 'react'
import './FeaturePages.css'

export default function RootCauseAnalysis() {
  const [breakdowns, setBreakdowns] = useState([])

  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const response = await fetch('http://localhost:5000/packets')
        const data = await response.json()
        if (!data || data.length === 0) return

        const issues = []

        // Issue 1: Blocked traffic analysis
        const blocked = data.filter(p => p.status === 'BLOCKED')
        if (blocked.length > 0) {
          issues.push({
            symptom: `${blocked.length} packets blocked`,
            cause: `Traffic to ${blocked[0]?.dest_ip} is in block list`,
            evidence: `Protocol: ${blocked[0]?.protocol}, Port: ${blocked[0]?.port}, Service: ${blocked[0]?.service}`
          })
        }

        // Issue 2: Heavy traffic analysis
        const heavyIPs = {}
        data.forEach(p => {
          heavyIPs[p.dest_ip] = (heavyIPs[p.dest_ip] || 0) + p.bytes
        })
        const topIP = Object.entries(heavyIPs)
          .sort((a, b) => b[1] - a[1])[0]
        if (topIP) {
          issues.push({
            symptom: 'High bandwidth consumption',
            cause: `Most traffic going to ${topIP[0]}`,
            evidence: `Total ${topIP[1]} bytes transferred to this destination`
          })
        }

        // Issue 3: Protocol analysis
        const protocols = {}
        data.forEach(p => {
          protocols[p.protocol] = (protocols[p.protocol] || 0) + 1
        })
        const topProtocol = Object.entries(protocols)
          .sort((a, b) => b[1] - a[1])[0]
        if (topProtocol) {
          issues.push({
            symptom: 'Dominant protocol detected',
            cause: `${topProtocol[0]} is most used protocol`,
            evidence: `${topProtocol[1]} out of ${data.length} packets use ${topProtocol[0]}`
          })
        }

        setBreakdowns(issues.length > 0 ? issues : [{
          symptom: 'No issues found',
          cause: 'Network traffic is normal',
          evidence: `${data.length} packets analyzed, all within normal parameters`
        }])

      } catch (err) {
        console.log('Waiting for firewall...')
      }
    }, 2000)
    return () => clearInterval(interval)
  }, [])

  return (
    <section className="page-panel feature-page">
      <h1>Root Cause Analysis (AI)</h1>
      <p>AI-generated breakdown from your live firewall traffic data.</p>

      <div className="analysis-grid">
        {breakdowns.length === 0 && (
          <p style={{padding: '1rem', color: '#888'}}>
            Analyzing traffic patterns...
          </p>
        )}
        {breakdowns.map((item, index) => (
          <article key={index} className="analysis-card">
            <h2>Issue {index + 1}</h2>
            <div className="analysis-row">
              <span>Symptom</span>
              <strong>{item.symptom}</strong>
            </div>
            <div className="analysis-row">
              <span>Cause</span>
              <strong>{item.cause}</strong>
            </div>
            <div className="analysis-row">
              <span>Evidence</span>
              <p>{item.evidence}</p>
            </div>
          </article>
        ))}
      </div>
    </section>
  )
}