export const startDashboardMockStream = (onUpdate) => {
  let state = {
    kpis: [
      { id: 'packets', label: 'Packets / sec', value: 8412, delta: 12.4, accent: '#5af1ff' },
      { id: 'flows', label: 'Active Flows', value: 1284, delta: 3.1, accent: '#4f8bff' },
      { id: 'apps', label: 'Apps Classified', value: 47, delta: 5, accent: '#7a60ff' },
      { id: 'blocked', label: 'Blocked', value: 326, delta: 18, accent: '#ff6d6f' }
    ],

    chartData: [
      { time: '10:00', ingress: 210, egress: 310 },
      { time: '10:05', ingress: 250, egress: 380 },
      { time: '10:10', ingress: 290, egress: 430 },
      { time: '10:15', ingress: 360, egress: 520 }
    ],

    distribution: [
      { name: 'Video', value: 42 },
      { name: 'Collab', value: 24 },
      { name: 'Social', value: 18 },
      { name: 'Cloud', value: 16 }
    ],

    insights: [
      { id: 'surge', title: 'Streaming traffic surge detected' },
      { id: 'p2p', title: 'Encrypted P2P pattern detected' }
    ],

    packets: [
      { id: '1', time: '12:00:01', domain: 'youtube.com', action: 'ALLOW' },
      { id: '2', time: '12:00:02', domain: 'netflix.com', action: 'BLOCK' }
    ],

    riskScore: 42
  };

  const emit = () => onUpdate({ ...state });

  emit();

  const interval = setInterval(() => {
    state.kpis = state.kpis.map(k => ({
      ...k,
      value: k.value + Math.floor(Math.random() * 20 - 10),
      delta: +(k.delta + (Math.random() * 2 - 1)).toFixed(1)
    }));

    state.chartData = [
      ...state.chartData.slice(1),
      {
        time: new Date().toLocaleTimeString().slice(0, 5),
        ingress: 200 + Math.random() * 200,
        egress: 250 + Math.random() * 250
      }
    ];

    state.packets = [
      {
        id: Date.now(),
        time: new Date().toLocaleTimeString(),
        domain: ['youtube.com', 'netflix.com', 'google.com'][Math.floor(Math.random() * 3)],
        action: Math.random() > 0.5 ? 'ALLOW' : 'BLOCK'
      },
      ...state.packets.slice(0, 9)
    ];

    state.riskScore = Math.max(0, Math.min(100, state.riskScore + (Math.random() * 4 - 2)));

    emit();
  }, 1000);

  return {
    stop: () => clearInterval(interval)
  };
};