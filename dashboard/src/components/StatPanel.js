/**
 * Grafana-style Stat Panel Component
 * Displays a single metric with optional trend indicator
 */
import React from 'react';

const StatPanel = ({ label, value, change, trend, unit = '', color = '#5794f2' }) => {
  const getTrendIcon = () => {
    if (!trend) return null;
    return trend === 'up' ? '↑' : trend === 'down' ? '↓' : '→';
  };

  const getTrendClass = () => {
    if (!change) return 'neutral';
    return change > 0 ? 'positive' : change < 0 ? 'negative' : 'neutral';
  };

  return (
    <div className="stat-panel">
      <div className="stat-panel-label">{label}</div>
      <div className="stat-panel-value" style={{ color }}>
        {value}{unit}
      </div>
      {change !== undefined && (
        <div className={`stat-panel-change ${getTrendClass()}`}>
          <span>{getTrendIcon()}</span>
          <span>{Math.abs(change)}{unit} from last hour</span>
        </div>
      )}
    </div>
  );
};

export default StatPanel;
