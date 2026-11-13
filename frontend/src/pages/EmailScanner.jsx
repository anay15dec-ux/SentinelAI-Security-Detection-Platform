import React, { useState, useEffect } from 'react';
import { Send, CheckCircle, XCircle } from 'lucide-react';
import RiskBadge from '../components/RiskBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorState from '../components/ErrorState';
import EmptyState from '../components/EmptyState';
import { scanEmail, getEmails } from '../services/api';

function EmailScanner() {
  const [form, setForm] = useState({ sender: '', subject: '', body: '', raw_headers: '' });
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [emails, setEmails] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [scanError, setScanError] = useState(null);

  const fetchEmails = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getEmails();
      setEmails(res.data?.emails || res.data || []);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchEmails(); }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setScanning(true);
    setScanError(null);
    setResult(null);
    try {
      const res = await scanEmail(form);
      setResult(res.data);
      fetchEmails();
    } catch (err) {
      setScanError(err.response?.data?.detail || err.message);
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="fade-in">
      <div className="page-header">
        <h1>Email Scanner</h1>
        <p>Analyze emails for phishing, spam, and threats</p>
      </div>

      <div className="card" style={{ marginBottom: 24 }}>
        <form className="scan-form" onSubmit={handleSubmit}>
          <div className="form-group">
            <label>Sender Email</label>
            <input
              type="text"
              placeholder="sender@example.com"
              value={form.sender}
              onChange={(e) => setForm({ ...form, sender: e.target.value })}
              required
            />
          </div>
          <div className="form-group">
            <label>Subject</label>
            <input
              type="text"
              placeholder="Email subject"
              value={form.subject}
              onChange={(e) => setForm({ ...form, subject: e.target.value })}
              required
            />
          </div>
          <div className="form-group">
            <label>Body</label>
            <textarea
              placeholder="Email body content..."
              value={form.body}
              onChange={(e) => setForm({ ...form, body: e.target.value })}
              rows={5}
            />
          </div>
          <div className="form-group">
            <label>Raw Headers (optional)</label>
            <textarea
              placeholder="Paste raw email headers here..."
              value={form.raw_headers}
              onChange={(e) => setForm({ ...form, raw_headers: e.target.value })}
              rows={3}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={scanning}>
            <Send size={16} />
            {scanning ? 'Scanning...' : 'Scan Email'}
          </button>
        </form>
      </div>

      {scanError && <ErrorState message={scanError} />}

      {result && (
        <div className="card results-section" style={{ marginBottom: 24 }}>
          <h3>Scan Results</h3>
          <div className="result-item">
            <span className="label">Risk Score</span>
            <span className="value">{(result.risk_score ?? 0).toFixed(1)}</span>
          </div>
          <div className="result-item">
            <span className="label">Risk Level</span>
            <span className="value"><RiskBadge level={result.risk_level} /></span>
          </div>
          <div className="result-item">
            <span className="label">Phishing</span>
            <span className="value" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {result.is_phishing ? <XCircle size={16} color="var(--danger)" /> : <CheckCircle size={16} color="var(--success)" />}
              {result.is_phishing ? 'Detected' : 'Not Detected'}
            </span>
          </div>
          <div className="result-item">
            <span className="label">Spam</span>
            <span className="value" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {result.is_spam ? <XCircle size={16} color="var(--warning)" /> : <CheckCircle size={16} color="var(--success)" />}
              {result.is_spam ? 'Detected' : 'Not Detected'}
            </span>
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
        <h3 style={{ marginBottom: 16, fontSize: 15, fontWeight: 600 }}>Previously Scanned Emails</h3>
        {loading ? (
          <LoadingSpinner message="Loading emails..." />
        ) : error ? (
          <ErrorState message={error} onRetry={fetchEmails} />
        ) : emails.length === 0 ? (
          <EmptyState title="No scanned emails" message="Scan an email above to see results here." />
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Sender</th>
                  <th>Subject</th>
                  <th>Risk</th>
                  <th>Phishing</th>
                  <th>Spam</th>
                  <th>Scanned At</th>
                </tr>
              </thead>
              <tbody>
                {emails.map((email) => (
                  <tr key={email.id}>
                    <td>{email.sender}</td>
                    <td>{email.subject}</td>
                    <td><RiskBadge level={email.risk_level} /></td>
                    <td>{email.is_phishing ? '⚠ Yes' : '✓ No'}</td>
                    <td>{email.is_spam ? '⚠ Yes' : '✓ No'}</td>
                    <td>{email.scanned_at ? new Date(email.scanned_at).toLocaleString() : '—'}</td>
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

export default EmailScanner;
