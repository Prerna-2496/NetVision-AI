import './RiskScore.css';

const radius = 104;
const circumference = 2 * Math.PI * radius;

export default function RiskScore({ score, maxScore = 100 }) {
  const progress = Math.min(Math.max(score, 0), maxScore);
  const offset = circumference - (progress / maxScore) * circumference;

  return (
    <section className="risk-card">
      <h2 className="risk-title">Risk Score</h2>

      <div className="risk-ring">
        <svg width="240" height="240" viewBox="0 0 240 240">
          <circle
            className="risk-ring-circle risk-ring-bg"
            cx="120"
            cy="120"
            r={radius}
          />
          <circle
            className="risk-ring-circle risk-ring-progress"
            cx="120"
            cy="120"
            r={radius}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>

        <div className="risk-score">
          <strong>{progress}</strong>
          <span>/ {maxScore}</span>
        </div>
      </div>
    </section>
  );
}