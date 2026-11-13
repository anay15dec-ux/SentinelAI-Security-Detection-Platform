import React from 'react';

function LoadingSpinner({ size = 40, message = 'Loading...' }) {
  return (
    <div className="loading-container">
      <div className="spinner" style={{ width: size, height: size }} />
      {message && <p className="loading-message">{message}</p>}

      <style>{`
        .loading-container {
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          padding: 60px 20px;
          gap: 16px;
        }

        .spinner {
          border: 3px solid var(--border-color);
          border-top-color: var(--accent);
          border-radius: 50%;
          animation: spin 0.8s linear infinite;
        }

        .loading-message {
          color: var(--text-muted);
          font-size: 14px;
        }
      `}</style>
    </div>
  );
}

export default LoadingSpinner;
