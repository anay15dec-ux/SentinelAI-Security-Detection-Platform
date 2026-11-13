import React from 'react';

const levelConfig = {
  low: { className: 'badge-low', label: 'Low' },
  safe: { className: 'badge-safe', label: 'Safe' },
  suspicious: { className: 'badge-suspicious', label: 'Suspicious' },
  medium: { className: 'badge-medium', label: 'Medium' },
  high: { className: 'badge-high', label: 'High' },
  critical: { className: 'badge-critical', label: 'Critical' },
};

function RiskBadge({ level }) {
  const normalizedLevel = (level || 'low').toLowerCase();
  const config = levelConfig[normalizedLevel] || levelConfig.low;

  return (
    <span className={`badge ${config.className}`}>
      {config.label}
    </span>
  );
}

export default RiskBadge;
