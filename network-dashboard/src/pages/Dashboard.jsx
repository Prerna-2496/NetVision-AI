import { FiActivity, FiShield, FiLayers, FiSlash } from 'react-icons/fi'
import { useDashboardData } from '../hooks/useWebSocket'
import StatCard from '../components/cards/StatCard'
import PacketChart from '../components/charts/PacketChart'
import AppsPieChart from '../components/charts/AppsPieChart'
import RiskScore from '../components/risk/RiskScore'
import LiveLogs from '../components/logs/LiveLogs'
import BlocklistManager from '../components/firewall/BlocklistManager'
import './Dashboard.css'

const iconMap = {
  packets: <FiActivity />,
  flows: <FiLayers />,
  apps: <FiShield />,
  blocked: <FiSlash />,
}

export default function Dashboard() {
  const data = useDashboardData();

  const {
    kpis = [],
    chartData = [],
    distribution = [],
    insights = [],
    packets = [],
    riskScore = 0
  } = data || {};

  return (
    <div className="dashboard-page">

      {/* KPI Cards Row */}
      <section className="dashboard-kpis">
        {kpis.map((item) => (
          <StatCard
            key={item.id}
            label={item.label}
            value={item.value}
            delta={item.delta}
            icon={iconMap[item.id]}
            accent={item.accent}
          />
        ))}
      </section>

      {/* AI Insights Row */}
      <section className="dashboard-insights-row">
        {insights.map((insight) => (
          <div key={insight.id} className={`insight-card insight-${insight.severity}`}>
            <h4>{insight.title}</h4>
            <p>{insight.description}</p>
          </div>
        ))}
      </section>

      {/* Chart Row */}
      <section className="dashboard-chart-row">
        <div className="dashboard-panel chart-panel">
          <h3 className="panel-title">Network Throughput</h3>
          <PacketChart data={chartData} />
        </div>
        <div className="dashboard-panel risk-panel">
          <h3 className="panel-title">Risk Score</h3>
          <RiskScore score={riskScore} />
        </div>
        <div className="dashboard-panel pie-panel">
          <h3 className="panel-title">App Distribution</h3>
          <AppsPieChart data={distribution} />
        </div>
      </section>

      {/* Live Logs Full Width */}
      <section className="dashboard-logs-row">
        <div className="dashboard-panel logs-panel">
          <LiveLogs packets={packets} />
        </div>
      </section>

      {/* Dynamic Firewall Control */}
      <section className="dashboard-logs-row">
        <div className="dashboard-panel">
          <BlocklistManager />
        </div>
      </section>

    </div>
  )
}