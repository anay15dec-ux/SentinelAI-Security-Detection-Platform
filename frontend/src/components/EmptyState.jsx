import React from 'react';
import { Inbox } from 'lucide-react';

function EmptyState({ icon: Icon = Inbox, title = 'No data yet', message = 'Data will appear here once available.' }) {
  return (
    <div className="empty-state">
      <div className="empty-icon">
        <Icon size={48} strokeWidth={1} />
      </div>
      <h3>{title}</h3>
      <p>{message}</p>

      <style>{`
        .empty-state {
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          padding: 60px 20px;
          text-align: center;
        }

        .empty-icon {
          color: var(--text-muted);
          margin-bottom: 16px;
          opacity: 0.5;
        }

        .empty-state h3 {
          color: var(--text-secondary);
          font-size: 16px;
          font-weight: 600;
          margin-bottom: 6px;
        }

        .empty-state p {
          color: var(--text-muted);
          font-size: 13px;
          max-width: 300px;
        }
      `}</style>
    </div>
  );
}

export default EmptyState;
