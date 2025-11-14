/**
 * Grafana-style Alert Card Component
 * Displays individual threat alerts
 */
import React from 'react';

const AlertCard = ({ alert, onClick }) => {
  const getSeverityClass = () => {
    const severity = alert.severity?.toLowerCase() || 'info';
    return severity;
  };

  const formatTimestamp = (timestamp) => {
    try {
      const date = new Date(timestamp);
      return date.toLocaleTimeString() + ' ' + date.toLocaleDateString();
    } catch {
      return timestamp;
    }
  };

  return (
    <div
      className={`alert-card ${getSeverityClass()}`}
      onClick={() => onClick && onClick(alert)}
      style={{ cursor: onClick ? 'pointer' : 'default' }}
    >
      <div className="alert-card-header">
        <span className={`alert-severity ${getSeverityClass()}`}>
          {alert.severity || 'UNKNOWN'}
        </span>
        <span className="alert-timestamp">
          {formatTimestamp(alert.timestamp)}
        </span>
      </div>

      <div className="alert-details">
        <div style={{ marginBottom: '8px', fontWeight: 500 }}>
          {alert.explanation || 'Suspicious activity detected'}
        </div>

        {alert.event && (
          <div className="alert-process">
            {alert.event.process_name || 'unknown.exe'}
            {alert.event.parent_process && (
              <span style={{ color: '#9fa7af' }}>
                {' ← '}{alert.event.parent_process}
              </span>
            )}
          </div>
        )}

        {alert.event && alert.event.command_line && (
          <div
            style={{
              fontSize: '11px',
              color: '#9fa7af',
              marginTop: '4px',
              fontFamily: "'Roboto Mono', monospace",
              wordBreak: 'break-all'
            }}
          >
            {alert.event.command_line.substring(0, 100)}
            {alert.event.command_line.length > 100 && '...'}
          </div>
        )}

        {alert.predicted_technique && alert.predicted_technique !== 'unknown' && (
          <div className="alert-technique">
            {alert.predicted_technique}
          </div>
        )}
      </div>
    </div>
  );
};

export default AlertCard;
