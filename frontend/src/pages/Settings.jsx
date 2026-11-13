import React, { useState, useEffect } from 'react';
import { Settings as SettingsIcon, Server, Database, Shield, Radio, Code2, CheckCircle2 } from 'lucide-react';
import api from '../services/api';

function Settings() {
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get('/health')
      .then((res) => setHealth(res.data))
      .catch(() => setHealth({ status: 'offline', database: 'disconnected' }))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="page-container">
      <div className="page-header">
        <h1 className="page-title">
          <SettingsIcon className="page-icon" /> System Settings & Status
        </h1>
        <p className="page-subtitle">
          Platform configurations, environment diagnostics, and active security rules.
        </p>
      </div>

      <div className="grid grid-2" style={{ gap: '1.5rem', marginBottom: '1.5rem' }}>
        <div className="card">
          <h2 style={{ fontSize: '1.1rem', fontWeight: 600, marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Server size={18} color="var(--accent)" /> Backend Service Health
          </h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', fontSize: '0.9rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Service Status:</span>
              <span className={`badge badge-${health?.status === 'ok' ? 'success' : 'danger'}`}>
                {health?.status || 'Unknown'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Database Connection:</span>
              <span className={`badge badge-${health?.database === 'connected' ? 'success' : 'danger'}`}>
                {health?.database || 'Disconnected'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Version:</span>
              <code>{health?.version || '1.0.0'}</code>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <span style={{ color: 'var(--text-muted)' }}>Framework:</span>
              <span>FastAPI + Uvicorn (Python 3.13)</span>
            </div>
          </div>
        </div>

        <div className="card">
          <h2 style={{ fontSize: '1.1rem', fontWeight: 600, marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Shield size={18} color="var(--secondary)" /> Threat Detection Modules
          </h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', fontSize: '0.85rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <CheckCircle2 size={16} color="var(--success)" /> Email Phishing & Spam Classifier (TF-IDF + ML)
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <CheckCircle2 size={16} color="var(--success)" /> Malicious URL & Homoglyph Detector
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <CheckCircle2 size={16} color="var(--success)" /> Email SPF, DKIM & DMARC Header Analyzer
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <CheckCircle2 size={16} color="var(--success)" /> Website Impersonation & Typosquatting Engine
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <CheckCircle2 size={16} color="var(--success)" /> Chrome Manifest V3 Browser Guard
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <CheckCircle2 size={16} color="var(--success)" /> Linux Packet Analyzer & Network Metadata Auditing
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <h2 style={{ fontSize: '1.1rem', fontWeight: 600, marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Code2 size={18} /> About SentinelAI
        </h2>
        <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', lineHeight: '1.6' }}>
          SentinelAI is an integrated cybersecurity threat analysis platform built for academic research in Linux and Shell Programming,
          Software Architecture, and Machine Learning. Designed following strict defensive cybersecurity principles, avoiding credential exposure,
          and enforcing explicit target authorization.
        </p>
      </div>
    </div>
  );
}

export default Settings;
