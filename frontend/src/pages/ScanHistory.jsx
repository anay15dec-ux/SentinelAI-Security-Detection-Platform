import React, { useState, useEffect } from 'react';
import { History, Filter, RefreshCw, CheckCircle2, XCircle } from 'lucide-react';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import EmptyState from '../components/EmptyState';
import { getHistory } from '../services/api';

function ScanHistory() {
  const [history, setHistory] = useState([]);
  const [filter, setFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchHistory = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getHistory({ limit: 100 });
      setHistory(res.data?.history || res.data || []);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, []);

  const filteredHistory = filter === 'all'
    ? history
    : history.filter((item) => (item.scan_type || '').toLowerCase() === filter.toLowerCase());

  if (loading) return <LoadingSpinner message="Loading scan records..." />;
  if (error) return <ErrorState message={error} onRetry={fetchHistory} />;

  return (
    <div className="page-container">
      <div className="page-header">
        <h1 className="page-title">
          <History className="page-icon" /> Scan History & Audit Trail
        </h1>
        <p className="page-subtitle">
          Complete chronological log of email, URL, domain, and vulnerability scans executed on the system.
        </p>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Filter size={18} color="var(--text-muted)" />
          <span style={{ fontSize: '0.9rem', color: 'var(--text-muted)' }}>Filter type:</span>
          <select
            className="input"
            style={{ width: 'auto', padding: '0.35rem 0.75rem' }}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          >
            <option value="all">All Scans</option>
            <option value="email">Email</option>
            <option value="url">URL</option>
            <option value="header">Header</option>
            <option value="website">Website</option>
            <option value="vulnerability">Vulnerability</option>
          </select>
        </div>

        <button className="btn btn-secondary" onClick={fetchHistory}>
          <RefreshCw size={16} /> Refresh
        </button>
      </div>

      <div className="card">
        {filteredHistory.length > 0 ? (
          <div className="table-responsive">
            <table className="table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Timestamp</th>
                  <th>Result Summary</th>
                </tr>
              </thead>
              <tbody>
                {filteredHistory.map((item, idx) => (
                  <tr key={idx}>
                    <td>
                      <span className="badge badge-secondary">{item.scan_type}</span>
                    </td>
                    <td style={{ maxWidth: '280px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      <code>{item.target || 'N/A'}</code>
                    </td>
                    <td>
                      {item.status === 'completed' || item.status === 'success' ? (
                        <span className="badge badge-success">Completed</span>
                      ) : (
                        <span className="badge badge-danger">{item.status}</span>
                      )}
                    </td>
                    <td style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      {item.started_at ? new Date(item.started_at).toLocaleString() : 'N/A'}
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      {typeof item.result_summary === 'object'
                        ? JSON.stringify(item.result_summary)
                        : (item.result_summary || '-')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title="No scan history found"
            message="Perform email or URL scans from the respective modules to populate the audit log."
          />
        )}
      </div>
    </div>
  );
}

export default ScanHistory;
