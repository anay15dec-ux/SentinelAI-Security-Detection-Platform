import React, { useState, useEffect } from 'react';
import { Wifi, Play, Square, AlertTriangle, Shield, Activity, RefreshCw } from 'lucide-react';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import EmptyState from '../components/EmptyState';
import { getNetworkStatus, getNetworkEvents, startCapture, stopCapture } from '../services/api';

function NetworkMonitor() {
  const [status, setStatus] = useState(null);
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState(null);

  const fetchData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [statusRes, eventsRes] = await Promise.all([
        getNetworkStatus(),
        getNetworkEvents({ limit: 50 }),
      ]);
      setStatus(statusRes.data);
      setEvents(eventsRes.data || []);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleStart = async () => {
    setActionLoading(true);
    setError(null);
    try {
      await startCapture();
      await fetchData();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Error starting capture. Requires root privileges.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleStop = async () => {
    setActionLoading(true);
    setError(null);
    try {
      await stopCapture();
      await fetchData();
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setActionLoading(false);
    }
  };

  if (loading && !status) return <LoadingSpinner message="Loading network monitor..." />;

  const isCapturing = status?.is_capturing || status?.running;

  return (
    <div className="page-container">
      <div className="page-header">
        <h1 className="page-title">
          <Wifi className="page-icon" /> Network Traffic Monitor
        </h1>
        <p className="page-subtitle">
          Passive Linux packet inspection, DNS query anomaly detection, and connection metadata tracking using tcpdump & tshark.
        </p>
      </div>

      {error && (
        <div className="error-banner" style={{ marginBottom: '1.5rem' }}>
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '1rem' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
              <span className={`status-indicator ${isCapturing ? 'status-active' : 'status-inactive'}`} />
              <h2 style={{ fontSize: '1.25rem', fontWeight: 600 }}>
                {isCapturing ? 'Capture Active' : 'Monitor Inactive'}
              </h2>
            </div>
            <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>
              Interface: <code>{status?.interface || 'eth0'}</code> | Storage: <code>{status?.pcap_dir || './logs'}</code>
            </p>
          </div>

          <div style={{ display: 'flex', gap: '0.75rem' }}>
            <button className="btn btn-secondary" onClick={fetchData}>
              <RefreshCw size={16} /> Refresh
            </button>
            {!isCapturing ? (
              <button className="btn btn-primary" onClick={handleStart} disabled={actionLoading}>
                <Play size={16} /> Start Capture
              </button>
            ) : (
              <button className="btn btn-danger" onClick={handleStop} disabled={actionLoading}>
                <Square size={16} /> Stop Capture
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <h3 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Shield size={18} color="var(--accent)" /> Capture Security Boundaries
        </h3>
        <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: '1.6' }}>
          Capture filters isolate metadata and DNS traffic only. Packet payload data, credentials, and TLS contents are strictly excluded.
          Third-party TLS traffic is not decrypted. Capture requires authorized Linux raw socket access.
        </p>
      </div>

      <div className="card">
        <h3 style={{ fontSize: '1.1rem', fontWeight: 600, marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Activity size={18} /> Network Events & DNS Log
        </h3>
        {events.length > 0 ? (
          <div className="table-responsive">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>Protocol</th>
                  <th>DNS Query / Detail</th>
                  <th>Suspicious</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e, idx) => (
                  <tr key={idx}>
                    <td style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      {e.captured_at ? new Date(e.captured_at).toLocaleTimeString() : 'N/A'}
                    </td>
                    <td><code>{e.source_ip}:{e.source_port}</code></td>
                    <td><code>{e.dest_ip}:{e.dest_port}</code></td>
                    <td><span className="badge badge-secondary">{e.protocol}</span></td>
                    <td style={{ fontSize: '0.85rem' }}>
                      {e.dns_query ? <span style={{ color: 'var(--accent)' }}>{e.dns_query}</span> : (e.details || '-')}
                    </td>
                    <td>
                      {e.is_suspicious ? (
                        <span className="badge badge-danger">Suspicious</span>
                      ) : (
                        <span className="badge badge-success">Normal</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title="No network events recorded"
            message="Start capture or run tcpdump to monitor network traffic metadata."
          />
        )}
      </div>
    </div>
  );
}

export default NetworkMonitor;
