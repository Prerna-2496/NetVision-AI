export function getInitialDashboardState() {
  return {
    kpis: [
      { id: 'packets', label: 'Total Packets', value: 0, delta: '0%', accent: '#3b82f6' },
      { id: 'flows', label: 'Allowed', value: 0, delta: '0%', accent: '#10b981' },
      { id: 'apps', label: 'Top Services', value: 0, delta: '0%', accent: '#f59e0b' },
      { id: 'blocked', label: 'Blocked', value: 0, delta: '0%', accent: '#ef4444' }
    ],
    chartData: [],
    distribution: [],
    insights: [],
    packets: [],
    riskScore: 0
  };
}

export async function fetchPackets() {
  try {
    const response = await fetch('http://localhost:5000/packets');
    const data = await response.json();
    return data || [];
  } catch (error) {
    console.log('Waiting for firewall server...');
    return [];
  }
}