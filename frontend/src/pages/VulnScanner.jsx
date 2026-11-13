import React, { useState } from 'react';
import { ShieldAlert, AlertTriangle, CheckCircle2, Search, Lock, Info } from 'lucide-react';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import RiskBadge from '../components/RiskBadge';
import { scanVulnerability } from '../services/api';

function VulnScanner() {
  const [targetUrl, setTargetUrl] = useState('http://localhost:8000');
  const [checkSql, setCheckSql] = useState(true);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    if (!targetUrl.trim()) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await scanVulnerability({
        target_url: targetUrl.trim(),
        check_sql_injection: checkSql,
      });
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Scan failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="page-container">
      <div className="page-header">
        <h1 className="page-title">
          <ShieldAlert className="page-icon" /> Authorized Vulnerability Assessment
        </h1>
        <p className="page-subtitle">
          Passive security header audit and controlled non-destructive SQL injection syntax checks on authorized targets.
        </p>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem', borderLeft: '4px solid var(--warning)' }}>
        <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
          <AlertTriangle color="var(--warning)" size={22} style={{ flexShrink: 0, marginTop: '2px' }} />
          <div>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--warning)', marginBottom: '0.25rem' }}>
              Authorization & Scope Enforcement Notice
            </h3>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: '1.5' }}>
              This tool performs passive scans strictly on authorized environments (localhost, 127.0.0.1, CTFs, and owned testbeds).
              External unauthorized targets are rejected by policy. All requests use non-destructive payloads with safe timeouts and rate limits.
            </p>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <form onSubmit={handleScan}>
          <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '1rem' }}>
            <div style={{ flex: '1 1 300px' }}>
              <label style={{ display: 'block', fontSize: '0.85rem', marginBottom: '0.4rem', color: 'var(--text-muted)' }}>
                Target URL (Authorized Host)
              </label>
              <input
                type="text"
                className="input"
                placeholder="http://localhost:8080/test?id=1"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                disabled={loading}
                required
              />
            </div>
            <div style={{ alignSelf: 'flex-end' }}>
              <button type="submit" className="btn btn-primary" disabled={loading}>
                <Search size={16} /> {loading ? 'Scanning...' : 'Start Assessment'}
              </button>
            </div>
          </div>

          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.9rem', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={checkSql}
              onChange={(e) => setCheckSql(e.target.checked)}
              disabled={loading}
            />
            <span>Include passive SQL injection indicator checks</span>
          </label>
        </form>
      </div>

      {loading && <LoadingSpinner message="Evaluating target security posture..." />}
      {error && <ErrorState message={error} onRetry={() => setError(null)} />}

      {result && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
            <h2 style={{ fontSize: '1.2rem', fontWeight: 600 }}>
              Assessment Findings for <code>{result.target_url}</code>
            </h2>
            <RiskBadge level={result.risk_level} />
          </div>

          {result.findings && result.findings.length > 0 ? (
            <div className="table-responsive">
              <table className="table">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Severity</th>
                    <th>Description</th>
                    <th>Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {result.findings.map((f, i) => (
                    <tr key={i}>
                      <td><span className="badge badge-secondary">{f.finding_type || f.type}</span></td>
                      <td>
                        <span className={`badge badge-${f.severity === 'high' ? 'danger' : f.severity === 'medium' ? 'warning' : 'info'}`}>
                          {f.severity}
                        </span>
                      </td>
                      <td style={{ fontSize: '0.9rem' }}>{f.description}</td>
                      <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                        <code>{typeof f.evidence === 'string' ? f.evidence : JSON.stringify(f.evidence)}</code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--success)', padding: '1rem 0' }}>
              <CheckCircle2 size={18} />
              <span>No vulnerabilities or missing security headers identified on target.</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default VulnScanner;
