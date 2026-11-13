import React, { useState } from 'react';
import { FileSearch, CheckCircle, XCircle } from 'lucide-react';
import RiskBadge from '../components/RiskBadge';
import ErrorState from '../components/ErrorState';
import { analyzeHeaders } from '../services/api';

function HeaderAnalyzer() {
  const [rawHeaders, setRawHeaders] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!rawHeaders.trim()) return;
    setAnalyzing(true);
    setError(null);
    setResult(null);
    try {
      const res = await analyzeHeaders({ raw_headers: rawHeaders.trim() });
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setAnalyzing(false);
    }
  };

  const AuthBadge = ({ label, value }) => {
    const pass = value && value.toLowerCase().includes('pass');
    return (
      <div className="result-item">
        <span className="label">{label}</span>
        <span className="value" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {pass ? <CheckCircle size={14} color="var(--success)" /> : <XCircle size={14} color="var(--danger)" />}
          <span style={{ color: pass ? 'var(--success)' : 'var(--danger)' }}>{value || 'N/A'}</span>
        </span>
      </div>
    );
  };

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1>Header Analyzer</h1>
        <p>Analyze email headers for authentication and anomalies</p>
      </div>

      <div className="card" style={{ marginBottom: 24 }}>
        <form className="scan-form" onSubmit={handleSubmit}>
          <div className="form-group">
            <label>Raw Email Headers</label>
            <textarea
              placeholder="Paste raw email headers here..."
              value={rawHeaders}
              onChange={(e) => setRawHeaders(e.target.value)}
              rows={10}
              required
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={analyzing}>
            <FileSearch size={16} />
            {analyzing ? 'Analyzing...' : 'Analyze Headers'}
          </button>
        </form>
      </div>

      {error && <ErrorState message={error} />}

      {result && (
        <div className="card results-section">
          <h3>Analysis Results</h3>
          <AuthBadge label="SPF" value={result.spf_result} />
          <AuthBadge label="DKIM" value={result.dkim_result} />
          <AuthBadge label="DMARC" value={result.dmarc_result} />

          <div className="result-item">
            <span className="label">Risk Score</span>
            <span className="value">{(result.risk_score ?? 0).toFixed(1)}</span>
          </div>
          <div className="result-item">
            <span className="label">Risk Level</span>
            <span className="value"><RiskBadge level={result.risk_level} /></span>
          </div>

          {result.anomalies && result.anomalies.length > 0 && (
            <div style={{ marginTop: 16 }}>
              <h4 style={{ fontSize: 14, marginBottom: 8, color: 'var(--text-secondary)' }}>Anomalies</h4>
              <ul className="reasons-list">
                {result.anomalies.map((a, i) => <li key={i}>{a}</li>)}
              </ul>
            </div>
          )}

          {result.headers && result.headers.length > 0 && (
            <div style={{ marginTop: 20 }}>
              <h4 style={{ fontSize: 14, marginBottom: 8, color: 'var(--text-secondary)' }}>Parsed Headers</h4>
              <div className="table-container">
                <table>
                  <thead>
                    <tr>
                      <th>Header</th>
                      <th>Value</th>
                      <th>Suspicious</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.headers.map((h, i) => (
                      <tr key={i}>
                        <td style={{ fontWeight: 500 }}>{h.name || h.header_name}</td>
                        <td style={{ maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{h.value || h.header_value}</td>
                        <td>{h.is_suspicious ? '⚠ Yes' : '✓ No'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default HeaderAnalyzer;
