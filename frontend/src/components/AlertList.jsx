import React from 'react';
import { AlertTriangle, AlertCircle, Info, CheckCircle } from 'lucide-react';

const severityConfig = {
  critical: { icon: AlertCircle, color: 'var(--danger)', bg: 'var(--danger-dim)' },
  high: { icon: AlertTriangle, color: 'var(--danger)', bg: 'var(--danger-dim)' },
  medium: { icon: AlertTriangle, color: 'var(--warning)', bg: 'var(--warning-dim)' },
  warning: { icon: AlertTriangle, color: 'var(--warning)', bg: 'var(--warning-dim)' },
  low: { icon: Info, color: 'var(--accent)', bg: 'var(--accent-dim)' },
  info: { icon: Info, color: 'var(--accent)', bg: 'var(--accent-dim)' },
  success: { icon: CheckCircle, color: 'var(--success)', bg: 'var(--success-dim)' },
};

function AlertList({ alerts = [] }) {
  if (alerts.length === 0) {
    return (
      <div style={{ padding: '20px', textAlign: 'center', color: 'var(--text-muted)' }}>
        No recent alerts
      </div>
    );
  }

  return (
    <div className="alert-list">
      {alerts.map((alert, i) => {
        const severity = (alert.severity || 'info').toLowerCase();
        const config = severityConfig[severity] || severityConfig.info;
        const Icon = config.icon;

        return (
          <div key={alert.id || i} className="alert-item">
            <div className="alert-icon" style={{ background: config.bg, color: config.color }}>
              <Icon size={16} />
            </div>
            <div className="alert-body">
              <div className="alert-title">{alert.title || 'Alert'}</div>
              <div className="alert-desc">{alert.description}</div>
            </div>
            <div className="alert-meta">
              <span className={`badge badge-${severity}`}>{severity}</span>
              {alert.created_at && (
                <span className="alert-time">
                  {new Date(alert.created_at).toLocaleString()}
                </span>
              )}
            </div>
          </div>
        );
      })}

      <style>{`
        .alert-list {
          display: flex;
          flex-direction: column;
          gap: 8px;
        }

        .alert-item {
          display: flex;
          align-items: flex-start;
          gap: 12px;
          padding: 14px 16px;
          background: var(--bg-input);
          border-radius: var(--radius);
          transition: background var(--transition);
        }

        .alert-item:hover {
          background: rgba(255,255,255,0.04);
        }

        .alert-icon {
          width: 32px;
          height: 32px;
          border-radius: var(--radius);
          display: flex;
          align-items: center;
          justify-content: center;
          flex-shrink: 0;
        }

        .alert-body {
          flex: 1;
          min-width: 0;
        }

        .alert-title {
          font-weight: 600;
          font-size: 13px;
          color: var(--text-primary);
          margin-bottom: 2px;
        }

        .alert-desc {
          font-size: 12px;
          color: var(--text-muted);
          line-height: 1.4;
        }

        .alert-meta {
          display: flex;
          flex-direction: column;
          align-items: flex-end;
          gap: 6px;
          flex-shrink: 0;
        }

        .alert-time {
          font-size: 11px;
          color: var(--text-muted);
          white-space: nowrap;
        }
      `}</style>
    </div>
  );
}

export default AlertList;
