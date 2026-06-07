import './StatCard.css'

export default function StatCard({ label, value, delta, icon, accent }) {
  return (
    <article className="stat-card">
      <div className="stat-card-head">
        <div className="stat-card-icon" style={{ color: accent, background: `${accent}22` }}>
          {icon}
        </div>
        <div className="stat-card-delta">{delta}</div>
      </div>
      <p className="stat-card-label">{label}</p>
      <h3 className="stat-card-value">{value}</h3>
    </article>
  )
}
