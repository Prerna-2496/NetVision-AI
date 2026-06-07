import { useState, useEffect } from 'react'
import './FeaturePages.css'

export default function AutoSuggestions() {
  const [suggestions, setSuggestions] = useState([])
  const [applied, setApplied] = useState({})

  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const response = await fetch('http://localhost:5000/packets')
        const data = await response.json()
        if (!data || data.length === 0) return

        const newSuggestions = []

        // Suggestion 1: Based on blocked packets
        const blocked = data.filter(p => p.status === 'BLOCKED')
        if (blocked.length > 0) {
          const blockedIPs = [...new Set(blocked.map(p => p.dest_ip))]
          newSuggestions.push({
            id: 1,
            title: 'Block Suspicious IPs',
            description: `Add ${blockedIPs[0]} to permanent block list. ${blocked.length} packets already blocked.`,
            recommended: true
          })
        }

        // Suggestion 2: Based on HTTPS traffic
        const httpsPackets = data.filter(p => p.service === 'HTTPS')
        if (httpsPackets.length > 5) {
          newSuggestions.push({
            id: 2,
            title: 'Enable Deep Packet Inspection',
            description: `${httpsPackets.length} HTTPS packets detected. Enable SNI extraction for better visibility.`,
            recommended: true
          })
        }

        // Suggestion 3: Based on DNS queries
        const dnsPackets = data.filter(p => p.service === 'DNS')
        if (dnsPackets.length > 0) {
          newSuggestions.push({
            id: 3,
            title: 'Monitor DNS Queries',
            description: `${dnsPackets.length} DNS queries detected. Enable DNS logging for security audit.`,
            recommended: false
          })
        }

        // Suggestion 4: General
        newSuggestions.push({
          id: 4,
          title: 'Export Traffic Report',
          description: `Export ${data.length} captured packets to CSV for analysis and compliance.`,
          recommended: false
        })

        setSuggestions(newSuggestions)
      } catch (err) {
        console.log('Waiting for firewall...')
      }
    }, 2000)
    return () => clearInterval(interval)
  }, [])

  function applyFix(id) {
    setApplied(prev => ({ ...prev, [id]: true }))
  }

  return (
    <section className="page-panel feature-page">
      <h1>Auto-Suggestions</h1>
      <p>AI-generated actions based on your live firewall traffic.</p>

      <div className="suggestion-grid">
        {suggestions.length === 0 && (
          <p style={{padding: '1rem', color: '#888'}}>
            Analyzing traffic for suggestions...
          </p>
        )}
        {suggestions.map((item) => (
          <article key={item.id} className="suggestion-card">
            <div className="suggestion-top">
              <h2>{item.title}</h2>
              {item.recommended && (
                <span className="recommended-pill">Recommended Fix</span>
              )}
            </div>
            <p>{item.description}</p>
            <div className="suggestion-actions">
              <button
                type="button"
                className="action-button"
                onClick={() => applyFix(item.id)}
                disabled={applied[item.id]}
              >
                {applied[item.id] ? '✅ Applied' : 'Apply fix'}
              </button>
              <button type="button" className="secondary-button">
                Review details
              </button>
            </div>
          </article>
        ))}
      </div>
    </section>
  )
}