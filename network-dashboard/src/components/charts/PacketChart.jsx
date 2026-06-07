import {
  AreaChart,
  Area,
  ResponsiveContainer,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
} from 'recharts'
import './PacketChart.css'

export default function PacketChart({ data = [] }) {

  // If no data yet, show placeholder
  if (!data || data.length === 0) {
    return (
      <section className="chart-card">
        <div className="panel-header">
          <div>
            <h2>Network Throughput</h2>
            <span>Mbps · last 1h</span>
          </div>
        </div>
        <div style={{
          height: '200px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: '#475569',
          fontSize: '0.85rem'
        }}>
          Waiting for traffic data...
        </div>
      </section>
    )
  }

  return (
    <section className="chart-card">
      <div className="panel-header">
        <div>
          <h2>Network Throughput</h2>
          <span>KB · last 10s</span>
        </div>
        <div style={{display: 'flex', gap: '1rem', fontSize: '0.75rem', color: '#64748b'}}>
          <span style={{color: '#3ee1ff'}}>● Ingress</span>
          <span style={{color: '#4f8bff'}}>● Egress</span>
        </div>
      </div>
      <div className="rechart-wrapper">
        <ResponsiveContainer width="100%" height={220}>
          <AreaChart
            data={data}
            margin={{ top: 10, right: 10, left: -20, bottom: 0 }}
          >
            <defs>
              <linearGradient id="ingressGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#3ee1ff" stopOpacity={0.35} />
                <stop offset="100%" stopColor="#3ee1ff" stopOpacity={0.02} />
              </linearGradient>
              <linearGradient id="egressGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#4f8bff" stopOpacity={0.32} />
                <stop offset="100%" stopColor="#4f8bff" stopOpacity={0.04} />
              </linearGradient>
            </defs>
            <CartesianGrid
              stroke="rgba(255,255,255,0.06)"
              vertical={false}
              strokeDasharray="3 8"
            />
            <XAxis
              dataKey="time"
              axisLine={false}
              tickLine={false}
              tick={{ fill: '#64748b', fontSize: 11 }}
            />
            <YAxis
              axisLine={false}
              tickLine={false}
              tick={{ fill: '#64748b', fontSize: 11 }}
              tickFormatter={(v) => `${v}KB`}
            />
            <Tooltip
              contentStyle={{
                background: 'rgba(15, 20, 32, 0.96)',
                border: '1px solid rgba(255,255,255,0.08)',
                borderRadius: 10,
                color: '#e2e8f0',
                fontSize: '0.82rem'
              }}
              labelStyle={{ color: '#94a3b8', marginBottom: '4px' }}
              formatter={(value, name) => [
                `${value} KB`,
                name === 'ingress' ? 'Ingress' : 'Egress'
              ]}
            />
            <Area
              type="monotone"
              dataKey="ingress"
              stroke="#3ee1ff"
              strokeWidth={2}
              fill="url(#ingressGradient)"
            />
            <Area
              type="monotone"
              dataKey="egress"
              stroke="#4f8bff"
              strokeWidth={2}
              fill="url(#egressGradient)"
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  )
}