import React, { useState, useEffect } from 'react';
import {
  Mail, ShieldAlert, Bug, Link2, Globe, KeyRound, Wifi, Search,
} from 'lucide-react';
import {
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip,
  LineChart, Line, XAxis, YAxis, CartesianGrid,
} from 'recharts';
import StatCard from '../components/StatCard';
import AlertList from '../components/AlertList';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import EmptyState from '../components/EmptyState';
import { getDashboardStats, getAlerts } from '../services/api';

const PIE_COLORS = ['#22c55e', '#f59e0b', '#ef4444'];

function Dashboard() {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [statsRes, alertsRes] = await Promise.all([
        getDashboardStats(),
        getAlerts(),
      ]);
      setStats(statsRes.data);
      setAlerts(alertsRes.data?.alerts || alertsRes.data || []);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchData(); }, []);

  if (loading) return <LoadingSpinner message="Loading dashboard..." />;
  if (error) return <ErrorState message={error} onRetry={fetchData} />;
  if (!stats) return <EmptyState title="No dashboard data" />;

  const statCards = [
    { icon: Mail, label: 'Emails Scanned', value: stats.total_emails_scanned ?? 0, color: 'var(--accent)' },
    { icon: ShieldAlert, label: 'Phishing Detected', value: stats.phishing_detected ?? 0, color: 'var(--danger)' },
    { icon: Bug, label: 'Spam Detected', value: stats.spam_detected ?? 0, color: 'var(--warning)' },
    { icon: Link2, label: 'Malicious URLs', value: stats.malicious_urls ?? 0, color: 'var(--danger)' },
    { icon: Globe, label: 'Suspicious Websites', value: stats.suspicious_websites ?? 0, color: 'var(--secondary)' },
    { icon: KeyRound, label: 'Auth Failures', value: stats.auth_failures ?? 0, color: 'var(--warning)' },
    { icon: Wifi, label: 'Network Anomalies', value: stats.network_anomalies ?? 0, color: 'var(--accent)' },
    { icon: Search, label: 'Vuln Findings', value: stats.vuln_findings ?? 0, color: 'var(--danger)' },
  ];

  const riskDist = stats.risk_distribution || {};
  const pieData = [
    { name: 'Low', value: riskDist.low || 0 },
    { name: 'Suspicious', value: riskDist.suspicious || 0 },
    { name: 'High', value: riskDist.high || 0 },
  ].filter((d) => d.value > 0);

  const scanActivity = stats.scan_activity || [];

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1>Dashboard</h1>
        <p>Security overview and threat intelligence</p>
      </div>

      <div className="stats-grid">
        {statCards.map((s) => (
          <StatCard key={s.label} icon={s.icon} label={s.label} value={s.value} color={s.color} />
        ))}
      </div>

      <div className="charts-grid">
        <div className="card">
          <h3 style={{ marginBottom: 16, fontSize: 15, fontWeight: 600 }}>Risk Distribution</h3>
          {pieData.length === 0 ? (
            <EmptyState title="No risk data" message="Scan some items to see distribution." />
          ) : (
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie
                  data={pieData}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={90}
                  dataKey="value"
                  stroke="none"
                  label={({ name, value }) => `${name}: ${value}`}
                >
                  {pieData.map((_, idx) => (
                    <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: 'var(--bg-card)',
                    border: '1px solid var(--border-color)',
                    borderRadius: 'var(--radius)',
                    color: 'var(--text-primary)',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="card">
          <h3 style={{ marginBottom: 16, fontSize: 15, fontWeight: 600 }}>Scan Activity</h3>
          {scanActivity.length === 0 ? (
            <EmptyState title="No activity data" message="Activity will appear as scans are performed." />
          ) : (
            <ResponsiveContainer width="100%" height={250}>
              <LineChart data={scanActivity}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border-color)" />
                <XAxis dataKey="date" stroke="var(--text-muted)" tick={{ fontSize: 12 }} />
                <YAxis stroke="var(--text-muted)" tick={{ fontSize: 12 }} />
                <Tooltip
                  contentStyle={{
                    background: 'var(--bg-card)',
                    border: '1px solid var(--border-color)',
                    borderRadius: 'var(--radius)',
                    color: 'var(--text-primary)',
                  }}
                />
                <Line type="monotone" dataKey="count" stroke="var(--accent)" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      <div className="card">
        <h3 style={{ marginBottom: 16, fontSize: 15, fontWeight: 600 }}>Recent Alerts</h3>
        <AlertList alerts={Array.isArray(alerts) ? alerts.slice(0, 10) : []} />
      </div>
    </div>
  );
}

export default Dashboard;
