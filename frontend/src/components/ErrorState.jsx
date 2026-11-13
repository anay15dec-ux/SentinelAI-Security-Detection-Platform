import React from 'react';
import { AlertOctagon, RefreshCcw } from 'lucide-react';

function ErrorState({ message = 'Something went wrong.', onRetry }) {
  return (
    <div className="error-state">
      <div className="error-icon">
        <AlertOctagon size={48} strokeWidth={1} />
      </div>
      <h3>Error</h3>
      <p>{message}</p>
      {onRetry && (
        <button className="btn btn-secondary" onClick={onRetry} style={{ marginTop: 16 }}>
          <RefreshCcw size={16} />
          Retry
        </button>
      )}

      <style>{`
        .error-state {
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          padding: 60px 20px;
          text-align: center;
        }

        .error-icon {
          color: var(--danger);
          margin-bottom: 16px;
          opacity: 0.7;
        }

        .error-state h3 {
          color: var(--danger);
          font-size: 16px;
          font-weight: 600;
          margin-bottom: 6px;
        }

        .error-state p {
          color: var(--text-muted);
          font-size: 13px;
          max-width: 400px;
        }
      `}</style>
    </div>
  );
}

export default ErrorState;
