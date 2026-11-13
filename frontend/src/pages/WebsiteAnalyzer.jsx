import React, { useState } from 'react';
import { Globe, Search, AlertTriangle, ShieldCheck, CheckCircle2, Lock, ArrowUpRight } from 'lucide-react';
import RiskBadge from '../components/RiskBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import { analyzeWebsite } from '../services/api';

function WebsiteAnalyzer() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await analyzeWebsite({ url: url.trim() });
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Error analyzing website');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="page-container">
      <div className="page-header">
        <h1 className="page-title">
          <Globe className="page-icon" /> Website Spoofing & Impersonation Analyzer
        </h1>
        <p className="page-subtitle">
          Detect brand impersonation, typosquatting domains, credential harvesting forms, and deceptive link structures.
        </p>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <form onSubmit={handleAnalyze} style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
          <div style={{ flex: '1 1 300px' }}>
            <input
              type="text"
              className="input"
              placeholder="https://example.com or domain name"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={loading}
              required
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={loading}>
            <Search size={16} /> {loading ? 'Analyzing...' : 'Analyze Website'}
          </button>
        </form>
      </div>

      {loading && <LoadingSpinner message="Inspecting target website security attributes..." />}
      {error && <ErrorState message={error} onRetry={() => setError(null)} />}

      {result && (
        <div className="grid grid-2" style={{ gap: '1.5rem' }}>
          <div className="card">
            <h2 style={{ fontSize: '1.2rem', fontWeight: 600, marginBottom: '1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>Analysis Summary</span>
              <RiskBadge level={result.risk_level} score={result.risk_score} />
            </h2>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', fontSize: '0.9rem' }}>
              <div><strong>Target URL:</strong> <code style={{ wordBreak: 'break-all' }}>{result.url}</code></div>
              <div><strong>Resolved Domain:</strong> <code>{result.domain}</code></div>
              <div><strong>Typosquatting Risk:</strong> {result.typosquatting_score > 0 ? `${(result.typosquatting_score * 100).toFixed(1)}% match` : 'None detected'}</div>
              <div><strong>Login Form Present:</strong> {result.has_login_form ? 'Yes (password input detected)' : 'No'}</div>
              <div><strong>External Form Action:</strong> {result.has_external_form_action ? 'Yes (potential credential exfiltration)' : 'No'}</div>
            </div>
          </div>

          <div className="card">
            <h2 style={{ fontSize: '1.2rem', fontWeight: 600, marginBottom: '1rem' }}>
              Detected Indicators & Reasons
            </h2>
            {result.reasons && result.reasons.length > 0 ? (
              <ul style={{ paddingLeft: '1.2rem', color: 'var(--text-muted)', lineHeight: '1.8', fontSize: '0.9rem' }}>
                {result.reasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--success)', marginTop: '1rem' }}>
                <CheckCircle2 size={18} />
                <span>No spoofing or impersonation anomalies detected for this domain.</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default WebsiteAnalyzer;
