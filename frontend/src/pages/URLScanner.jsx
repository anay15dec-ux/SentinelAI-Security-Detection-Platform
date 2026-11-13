import React, { useState, useEffect } from 'react';
import { Search, Lock, Unlock } from 'lucide-react';
import RiskBadge from '../components/RiskBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import EmptyState from '../components/EmptyState';
import { scanURL, getURLScans } from '../services/api';

function URLScanner() {
  const [url, setUrl] = useState('');
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [scanError, setScanError] = useState(null);

  const fetchScans = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getURLScans();
      setScans(res.data?.scans || res.data || []);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchScans(); }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;
    setScanning(true);
    setScanError(null);
    setResult(null);
    try {
      const res = await scanURL({ url: url.trim() });
      setResult(res.data);
      fetchScans();
    } catch (err) {
      setScanError(err.response?.data?.detail || err.message);
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1>URL Scanner</h1>
        <p>Check URLs for malicious content and reputation</p>
      </div>

      <div className="card" style={{ marginBottom: 24 }}>
        <form className="scan-form" onSubmit={handleSubmit} style={{ display: 'flex', gap: 12 }}>
          <input
            type="url"
            placeholder="https://example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            required
            style={{ flex: 1 }}
          />
          <button type="submit" className="btn btn-primary" disabled={scanning}>
            <Search size={16} />
            {scanning ? 'Scanning...' : 'Scan URL'}
          </button>
        </form>
      </div>

      {scanError && <ErrorState message={scanError} />}

      {result && (
        <div className="card results-section" style={{ marginBottom: 24 }}>
          <h3>Scan Results</h3>
          <div className="result-item">
            <span className="label">URL</span>
            <span className="value" style={{ wordBreak: 'break-all' }}>{result.url}</span>
          </div>
          <div className="result-item">
            <span className="label">Domain</span>
            <span className="value">{result.domain}</span>
          </div>
          <div className="result-item">
            <span className="label">HTTPS</span>
            <span className="value" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {result.is_https ? <Lock size={14} color="var(--success)" /> : <Unlock size={14} color="var(--danger)" />}
              {result.is_https ? 'Secure' : 'Not Secure'}
            </span>
          </div>
          <div className="result-item">
            <span className="label">Risk Score</span>
            <span className="value">{(result.risk_score ?? 0).toFixed(1)}</span>
          </div>
          <div className="result-item">
            <span className="label">Risk Level</span>
            <span className="value"><RiskBadge level={result.risk_level} /></span>
          </div>
          <div className="result-item">
            <span className="label">Reputation</span>
            <span className="value">{result.reputation_status || 'Unknown'}</span>
          </div>
          {result.reasons && result.reasons.length > 0 && (
            <div style={{ marginTop: 16 }}>
              <h4 style={{ fontSize: 14, marginBottom: 8, color: 'var(--text-secondary)' }}>Reasons</h4>
              <ul className="reasons-list">
                {result.reasons.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          )}
        </div>
      )}

      <div className="card">
        <h3 style={{ marginBottom: 16, fontSize: 15, fontWeight: 600 }}>Previous URL Scans</h3>
        {loading ? (
          <LoadingSpinner message="Loading scans..." />
        ) : error ? (
          <ErrorState message={error} onRetry={fetchScans} />
        ) : scans.length === 0 ? (
          <EmptyState title="No URL scans" message="Scan a URL above to see results here." />
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Domain</th>
                  <th>HTTPS</th>
                  <th>Risk</th>
                  <th>Reputation</th>
                  <th>Scanned At</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.url}</td>
                    <td>{s.domain}</td>
                    <td>{s.is_https ? '🔒' : '🔓'}</td>
                    <td><RiskBadge level={s.risk_level} /></td>
                    <td>{s.reputation_status || '—'}</td>
                    <td>{s.scanned_at ? new Date(s.scanned_at).toLocaleString() : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default URLScanner;
