import React, { useState, useEffect } from 'react';
import { Mail, CheckCircle2, AlertTriangle, RefreshCw, Key, ShieldCheck, ShieldAlert } from 'lucide-react';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import EmptyState from '../components/EmptyState';
import RiskBadge from '../components/RiskBadge';
import { getGmailStatus, startGmailAuth, fetchGmailEmails } from '../services/api';

function GmailIntegration() {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [fetching, setFetching] = useState(false);
  const [error, setError] = useState(null);
  const [fetchResult, setFetchResult] = useState(null);

  const loadStatus = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getGmailStatus();
      setStatus(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const handleConnect = async () => {
    try {
      const res = await startGmailAuth();
      if (res.data?.auth_url) {
        window.location.href = res.data.auth_url;
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to initiate Gmail OAuth. Check credentials in .env.');
    }
  };

  const handleFetchEmails = async () => {
    setFetching(true);
    setError(null);
    setFetchResult(null);
    try {
      const res = await fetchGmailEmails();
      setFetchResult(res.data);
      loadStatus();
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Error fetching Gmail emails');
    } finally {
      setFetching(false);
    }
  };

  if (loading) return <LoadingSpinner message="Checking Gmail connection..." />;
  if (error && !status) return <ErrorState message={error} onRetry={loadStatus} />;

  const isAuth = status?.authenticated;

  return (
    <div className="page-container">
      <div className="page-header">
        <h1 className="page-title">
          <Mail className="page-icon" /> Gmail Integration
        </h1>
        <p className="page-subtitle">
          Automated mailbox monitoring using official Google OAuth 2.0 and read-only Gmail API.
        </p>
      </div>

      {/* Privacy Notice Banner */}
      <div className="card" style={{ marginBottom: '1.5rem', borderLeft: '4px solid #f59e0b', background: 'rgba(245, 158, 11, 0.08)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <ShieldAlert size={22} color="#f59e0b" style={{ flexShrink: 0 }} />
          <div>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-main)' }}>
              Gmail Integration Disabled (Privacy Mode Active)
            </h3>
            <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem', marginTop: '0.2rem', lineHeight: '1.4' }}>
              All Gmail polling, automatic email fetching, background token renewal, and Google API calls are completely halted. Your credentials and stored database history remain safely preserved.
            </p>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '1rem' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
              <ShieldAlert size={20} color="#f59e0b" />
              <h2 style={{ fontSize: '1.25rem', fontWeight: 600 }}>
                Temporarily Disabled for Privacy
              </h2>
            </div>
            <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>
              Mailbox monitoring is suspended. No automated API calls, polling, or sync will occur.
            </p>
          </div>

          <div style={{ display: 'flex', gap: '0.75rem' }}>
            <button
              className="btn btn-secondary"
              disabled
              title="Gmail integration is temporarily disabled for privacy."
              style={{ opacity: 0.6, cursor: 'not-allowed' }}
            >
              <Key size={16} /> Disabled for Privacy
            </button>
          </div>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginBottom: '1.5rem' }}>
        <div className="card">
          <h3 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <ShieldCheck size={18} color="var(--accent)" /> OAuth Security Principles
          </h3>
          <ul style={{ color: 'var(--text-muted)', fontSize: '0.85rem', lineHeight: '1.6', paddingLeft: '1.2rem' }}>
            <li>Password is NEVER requested or stored anywhere in this platform.</li>
            <li>Restricted strictly to the minimum required <code>gmail.readonly</code> scope.</li>
            <li>Tokens stored locally in encrypted session format; never written to public logs.</li>
            <li>Duplicate emails prevented via unique message ID indexing in SQLite.</li>
          </ul>
        </div>

        <div className="card">
          <h3 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '0.75rem' }}>
            Configuration Details
          </h3>
          <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: '1.8' }}>
            <div><strong>Status:</strong> <span style={{ color: '#f59e0b', fontWeight: 500 }}>Disabled (Privacy Mode)</span></div>
            <div><strong>Background Polling:</strong> Suspended (0 req/s)</div>
            <div><strong>Google API Access:</strong> Blocked</div>
            <div><strong>Redirect URI:</strong> <code>http://localhost:8010/api/gmail/callback</code></div>
            <div><strong>Scopes:</strong> <code>https://www.googleapis.com/auth/gmail.readonly</code></div>
          </div>
        </div>
      </div>

      {fetchResult && (
        <div className="card">
          <h3 style={{ fontSize: '1.1rem', fontWeight: 600, marginBottom: '1rem' }}>
            Scan Results ({fetchResult.messages_scanned ?? 0} emails processed)
          </h3>
          {fetchResult.results?.length > 0 ? (
            <div className="table-responsive">
              <table className="table">
                <thead>
                  <tr>
                    <th>Sender</th>
                    <th>Subject</th>
                    <th>Risk</th>
                    <th>Flags</th>
                    <th>Reasons</th>
                  </tr>
                </thead>
                <tbody>
                  {fetchResult.results.map((r, i) => (
                    <tr key={i}>
                      <td>{r.sender}</td>
                      <td>{r.subject}</td>
                      <td><RiskBadge level={r.risk_level} score={r.risk_score} /></td>
                      <td>
                        {r.is_phishing && <span className="badge badge-danger" style={{ marginRight: '4px' }}>Phishing</span>}
                        {r.is_spam && <span className="badge badge-warning">Spam</span>}
                        {!r.is_phishing && !r.is_spam && <span className="badge badge-success">Clean</span>}
                      </td>
                      <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                        {r.reasons?.join(', ') || 'No anomalies detected'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title="No new emails" message="All recent emails have already been scanned." />
          )}
        </div>
      )}
    </div>
  );
}

export default GmailIntegration;
