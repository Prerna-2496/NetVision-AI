import './AIInsights.css';

export default function AIInsights({ insights }) {
  return (
    <section className="insights-card">
      <h2>AI Insights</h2>
      <div className="insight-list">
        {insights.map((item) => (
          <article key={item.id} className={`insight-item ${item.variant}`}>
            <h3>{item.title}</h3>
            <p>{item.detail}</p>
          </article>
        ))}
      </div>
    </section>
  );
}
