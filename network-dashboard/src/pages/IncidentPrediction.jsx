import { useState, useEffect } from 'react'
import './FeaturePages.css'

export default function IncidentPrediction() {
  const [prediction, setPrediction] = useState({
    label: 'Analyzing...',
    color: 'low',
    message: 'Waiting for firewall data...',
    confidence: 0,
    blockedCount: 0,
    totalCount: 0
  })

  async function analyzePrediction() {
    try {
      const response = await fetch('http://localhost:5000/packets')
      const data = await response.json()
      if (!data || data.length === 0) return

      const total = data.length
      const blocked = data.filter(p => p.status === 'BLOCKED').length
      const blockRate = (blocked / total) * 100
      const largePackets = data.filter(p => p.bytes > 5000).length

      let label, color, message, confidence

      if (blockRate > 30 || largePackets > 10) {
        label = 'High'
        color = 'high'
        message = `High risk! ${blocked} packets blocked (${blockRate.toFixed(1)}% block rate).`
        confidence = 90
      } else if (blockRate > 10 || largePackets > 5) {
        label = 'Medium'
        color = 'medium'
        message = `Moderate risk. ${blocked} packets blocked out of ${total}.`
        confidence = 75
      } else {
        label = 'Low'
        color = 'low'
        message = `System stable. Only ${blocked} packets blocked out of ${total} total.`
        confidence = 85
      }

      setPrediction({ label, color, message, confidence, blockedCount: blocked, totalCount: total })
    } catch (err) {
      console.log('Waiting for firewall...')
    }
  }

  useEffect(() => {
    analyzePrediction()
    const interval = setInterval(analyzePrediction, 10000) // refresh every 10 seconds
    return () => clearInterval(interval)
  }, [])

  return (
    <section className="page-panel feature-page">
      <h1>Incident Prediction</h1>
      <p>Risk assessment based on your live firewall traffic patterns.</p>

      <article className="prediction-card">
        <div className="prediction-header">
          <div>
            <span>Risk level</span>
            <h2 className={prediction.color}>{prediction.label}</h2>
          </div>
          <button type="button" className="refresh-button" onClick={analyzePrediction}>
            Refresh Prediction
          </button>
        </div>
        <p className="prediction-message">{prediction.message}</p>
        <div className="prediction-meta">
          <span>Confidence: {prediction.confidence}%</span>
          <span>Based on {prediction.totalCount} packets</span>
        </div>
      </article>

      <div className="metric-grid" style={{marginTop: '1.5rem'}}>
        <article className="metric-card">
          <span>Total Analyzed</span>
          <strong>{prediction.totalCount}</strong>
        </article>
        <article className="metric-card">
          <span>Threats Blocked</span>
          <strong>{prediction.blockedCount}</strong>
        </article>
        <article className="metric-card">
          <span>Block Rate</span>
          <strong>
            {prediction.totalCount > 0
              ? ((prediction.blockedCount / prediction.totalCount) * 100).toFixed(1)
              : 0}%
          </strong>
        </article>
      </div>
    </section>
  )
}