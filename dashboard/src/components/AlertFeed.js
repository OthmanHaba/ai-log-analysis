import React from 'react';
import './AlertFeed.css';

function AlertFeed({ alerts, onAlertClick, selectedAlert }) {
  const formatTime = (timestamp) => {
    const date = new Date(timestamp);
    return date.toLocaleTimeString();
  };

  return (
    <div className="card alert-feed">
      <div className="card-header">
        <span>Real-time Alert Feed</span>
        <span className="alert-count">{alerts.length} alerts</span>
      </div>

      <div className="alert-list">
        {alerts.length === 0 ? (
          <div className="no-alerts">
            <p>No alerts yet. Monitoring for threats...</p>
            <div className="pulse-indicator"></div>
          </div>
        ) : (
          alerts.map((alert, index) => (
            <div
              key={index}
              className={`alert-item ${selectedAlert === alert ? 'selected' : ''} ${
                alert.prediction.is_threat ? 'threat' : 'benign'
              }`}
              onClick={() => onAlertClick(alert)}
            >
              <div className="alert-item-header">
                <span className={`severity-badge severity-${alert.prediction.severity}`}>
                  {alert.prediction.severity}
                </span>
                <span className="alert-time">{formatTime(alert.timestamp)}</span>
              </div>

              <div className="alert-item-body">
                <div className="alert-process">
                  <strong>{alert.event.process_name}</strong>
                  {alert.event.parent_process && (
                    <span className="parent-process"> ← {alert.event.parent_process}</span>
                  )}
                </div>

                <div className="alert-user">
                  User: {alert.event.user} | Host: {alert.event.src_ip}
                </div>

                <div className="alert-score">
                  Threat Score: <strong>{(alert.prediction.threat_score * 100).toFixed(1)}%</strong>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export default AlertFeed;
