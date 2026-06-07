import { useEffect, useState } from 'react';
import { getInitialDashboardState } from '../data/dummyData';

const safeState = getInitialDashboardState();

export function useDashboardData() {
  const [dashboardData, setDashboardData] = useState(safeState);

  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const response = await fetch('http://localhost:5000/packets');
        const packetsData = await response.json();

        if (!packetsData || packetsData.length === 0) {
          console.log('Waiting for firewall data...');
          return;
        }

        setDashboardData((prev) => {
          const totalPackets = packetsData.length;
          const blockedPackets = packetsData.filter(p => p.status === 'BLOCKED').length;
          const allowedPackets = totalPackets - blockedPackets;
          const blockPercentage = totalPackets > 0 ? ((blockedPackets / totalPackets) * 100).toFixed(2) : 0;

          const protocolCounts = {};
          packetsData.forEach(pkt => {
            const protocol = pkt.protocol || 'Unknown';
            protocolCounts[protocol] = (protocolCounts[protocol] || 0) + 1;
          });

          const serviceCounts = {};
          packetsData.forEach(pkt => {
            const service = pkt.service || pkt.port;
            serviceCounts[service] = (serviceCounts[service] || 0) + 1;
          });

          const topServices = Object.entries(serviceCounts)
            .map(([name, count]) => ({ name, value: count }))
            .sort((a, b) => b.value - a.value)
            .slice(0, 5);

          const chartData = packetsData.slice(-10).map((pkt, idx) => ({
            time: `${10 - idx}s ago`,
            ingress: Math.round((pkt.bytes || 0) / 1024 * 10) / 10,  // incoming bytes in KB
            egress: Math.round((pkt.bytes || 0) / 2048 * 10) / 10,   // outgoing estimate
            packets: packetsData.slice(0, idx + 1).length,
            blocked: packetsData.slice(0, idx + 1).filter(p => p.status === 'BLOCKED').length,
          }));

          // ── Updated packets with domain field ──
          const packets = packetsData.map((pkt, idx) => ({
            id: idx,
            time: new Date().toLocaleTimeString(),
            src_ip: pkt.src_ip || 'Unknown',
            dest_ip: pkt.dest_ip || 'Unknown',
            domain: pkt.domain || pkt.dest_ip || 'Unknown',  // ← NEW: SNI domain
            protocol: pkt.protocol || 'Unknown',
            port: pkt.port || 0,
            service: pkt.service || 'Unknown',
            status: pkt.ml_status || pkt.status,
            app_type: pkt.app_type || 'Unknown',
            bytes: pkt.bytes || 0
          }));

          const kpis = [
            { id: 'packets', label: 'Total Packets', value: totalPackets, delta: '+5%', accent: '#3b82f6' },
            { id: 'flows', label: 'Allowed', value: allowedPackets, delta: '+2%', accent: '#10b981' },
            { id: 'apps', label: 'Top Services', value: topServices.length, delta: '+1%', accent: '#f59e0b' },
            { id: 'blocked', label: 'Blocked', value: blockedPackets, delta: blockPercentage + '%', accent: '#ef4444' }
          ];

          const insights = [
            {
              id: 1,
              title: 'Traffic Analysis',
              description: `${totalPackets} packets captured. ${blockPercentage}% blocked.`,
              severity: blockPercentage > 20 ? 'high' : 'low'
            },
            {
              id: 2,
              title: 'Protocol Distribution',
              description: `Top: ${Object.entries(protocolCounts).sort((a, b) => b[1] - a[1])[0]?.[0] || 'N/A'}`,
              severity: 'medium'
            },
            {
              id: 3,
              title: 'Top Services',
              description: topServices.slice(0, 3).map(s => s.name).join(', ') || 'None detected',
              severity: 'low'
            }
          ];

          const riskScore = Math.min((blockedPackets / (totalPackets || 1)) * 100, 100);

          return {
            ...prev,
            packets,
            kpis,
            chartData,
            distribution: topServices,
            insights,
            riskScore: Math.round(riskScore)
          };
        });
      } catch (error) {
        console.log('Connecting to firewall server...');
      }
    }, 1000);

    return () => clearInterval(interval);
  }, []);

  return dashboardData;
}