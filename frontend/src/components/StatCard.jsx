import React from 'react';
import { TrendingUp, TrendingDown } from 'lucide-react';

function StatCard({ icon: Icon, label, value, trend, trendDirection, color }) {
  const accentColor = color || 'var(--accent)';

  return (
    <div className="card stat-card">
      <div className="stat-card-header">
        <div className="stat-icon" style={{ background: `${accentColor}15`, color: accentColor }}>
          {Icon && <Icon size={20} />}
        </div>
        {trend !== undefined && trend !== null && (
          <div className={`stat-trend ${trendDirection === 'down' ? 'trend-down' : 'trend-up'}`}>
            {trendDirection === 'down' ? <TrendingDown size={14} /> : <TrendingUp size={14} />}
            <span>{trend}</span>
          </div>
        )}
      </div>
      <div className="stat-value">{value ?? '—'}</div>
      <div className="stat-label">{label}</div>

      <style>{`
        .stat-card {
          display: flex;
          flex-direction: column;
          gap: 4px;
        }

        .stat-card-header {
          display: flex;
          justify-content: space-between;
          align-items: flex-start;
          margin-bottom: 8px;
        }

        .stat-icon {
          width: 40px;
          height: 40px;
          border-radius: var(--radius);
          display: flex;
          align-items: center;
          justify-content: center;
        }

        .stat-value {
          font-size: 28px;
          font-weight: 700;
          color: var(--text-primary);
          line-height: 1.2;
        }

        .stat-label {
          font-size: 13px;
          color: var(--text-muted);
        }

        .stat-trend {
          display: flex;
          align-items: center;
          gap: 3px;
          font-size: 12px;
          font-weight: 600;
          padding: 2px 8px;
          border-radius: 20px;
        }

        .trend-up {
          color: var(--success);
          background: var(--success-dim);
        }

        .trend-down {
          color: var(--danger);
          background: var(--danger-dim);
        }
      `}</style>
    </div>
  );
}

export default StatCard;
