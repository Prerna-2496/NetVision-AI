import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';
import './AppsPieChart.css';

export default function AppsPieChart({ data }) {
  return (
    <section className="pie-card">
      <div className="panel-header">
        <h2>App Distribution</h2>
      </div>

      <div className="pie-chart-wrapper">
        <ResponsiveContainer width="100%" height={280}>
          <PieChart>
            <Pie
              data={data}
              dataKey="value"
              nameKey="name"
              innerRadius={60}
              outerRadius={95}
              paddingAngle={6}
              stroke="none"
              cx="50%"
              cy="50%"
            >
              {data.map((entry, index) => (
                <Cell
                  key={`cell-${index}`}
                  fill={entry.color || '#4f8bff'}
                />
              ))}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
      </div>

      <div className="pie-legend">
        {data.map((entry) => (
          <div className="pie-legend-item" key={entry.name}>
            <span className="pie-legend-key">
              <span
                className="pie-legend-dot"
                style={{ background: entry.color || '#4f8bff' }}
              />
              {entry.name}
            </span>
            <span className="pie-legend-value">{entry.value}%</span>
          </div>
        ))}
      </div>
    </section>
  );
}