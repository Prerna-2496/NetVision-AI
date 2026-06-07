import { useState, useEffect } from 'react'

export default function BlocklistManager() {
  const [blockedIPs, setBlockedIPs] = useState([])
  const [inputIP, setInputIP] = useState('')
  const [message, setMessage] = useState('')
  const [loading, setLoading] = useState(false)

  // Load current blocklist
  async function loadBlocklist() {
    try {
      const res = await fetch('http://localhost:5000/blocklist')
      const data = await res.json()
      setBlockedIPs(data.blocked_ips || [])
    } catch (err) {
      console.log('Server not running')
    }
  }

  useEffect(() => {
    loadBlocklist()
    const interval = setInterval(loadBlocklist, 5000)
    return () => clearInterval(interval)
  }, [])

  // Block an IP
  async function blockIP() {
    if (!inputIP.trim()) return
    setLoading(true)
    try {
      const res = await fetch('http://localhost:5000/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: inputIP.trim() })
      })
      const data = await res.json()
      setMessage(data.message)
      setInputIP('')
      loadBlocklist()
    } catch (err) {
      setMessage('Error connecting to server')
    }
    setLoading(false)
    setTimeout(() => setMessage(''), 3000)
  }

  // Unblock an IP
  async function unblockIP(ip) {
    setLoading(true)
    try {
      const res = await fetch('http://localhost:5000/unblock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip })
      })
      const data = await res.json()
      setMessage(data.message)
      loadBlocklist()
    } catch (err) {
      setMessage('Error connecting to server')
    }
    setLoading(false)
    setTimeout(() => setMessage(''), 3000)
  }

  return (
    <div style={{
      background: '#1a1f2e',
      border: '1px solid #2d3748',
      borderRadius: '12px',
      padding: '1.5rem',
      marginTop: '1.5rem'
    }}>
      <h3 style={{color: '#e2e8f0', margin: '0 0 1rem 0', fontSize: '1rem'}}>
        🛡️ Dynamic Firewall Control
      </h3>

      {/* Input to block new IP */}
      <div style={{display: 'flex', gap: '0.75rem', marginBottom: '1rem'}}>
        <input
          type="text"
          value={inputIP}
          onChange={(e) => setInputIP(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && blockIP()}
          placeholder="Enter IP to block (e.g. 52.168.117.168)"
          style={{
            flex: 1,
            background: '#0f1420',
            border: '1px solid #2d3748',
            borderRadius: '8px',
            padding: '0.6rem 1rem',
            color: '#e2e8f0',
            fontSize: '0.85rem',
            outline: 'none'
          }}
        />
        <button
          onClick={blockIP}
          disabled={loading || !inputIP.trim()}
          style={{
            background: '#ef4444',
            color: 'white',
            border: 'none',
            borderRadius: '8px',
            padding: '0.6rem 1.25rem',
            fontWeight: '600',
            fontSize: '0.85rem',
            cursor: 'pointer',
            opacity: loading ? 0.6 : 1
          }}
        >
          🚫 Block IP
        </button>
      </div>

      {/* Message */}
      {message && (
        <div style={{
          background: '#1e2538',
          border: '1px solid #38bdf8',
          borderRadius: '6px',
          padding: '0.5rem 0.75rem',
          color: '#38bdf8',
          fontSize: '0.82rem',
          marginBottom: '1rem'
        }}>
          {message}
        </div>
      )}

      {/* Blocked IPs list */}
      <div>
        <p style={{color: '#64748b', fontSize: '0.78rem', marginBottom: '0.5rem'}}>
          CURRENTLY BLOCKED ({blockedIPs.length})
        </p>
        {blockedIPs.length === 0 ? (
          <p style={{color: '#475569', fontSize: '0.85rem'}}>No IPs blocked</p>
        ) : (
          <div style={{display: 'flex', flexDirection: 'column', gap: '0.4rem'}}>
            {blockedIPs.map((ip, idx) => (
              <div key={idx} style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                background: '#0f1420',
                border: '1px solid #ef444430',
                borderRadius: '6px',
                padding: '0.5rem 0.75rem'
              }}>
                <span style={{color: '#ef4444', fontFamily: 'monospace', fontSize: '0.85rem'}}>
                  ❌ {ip}
                </span>
                <button
                  onClick={() => unblockIP(ip)}
                  style={{
                    background: '#10b98120',
                    color: '#10b981',
                    border: '1px solid #10b98140',
                    borderRadius: '6px',
                    padding: '0.25rem 0.6rem',
                    fontSize: '0.75rem',
                    cursor: 'pointer',
                    fontWeight: '600'
                  }}
                >
                  ✅ Unblock
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}