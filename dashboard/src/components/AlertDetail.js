import React from 'react';
import './AlertDetail.css';

function AlertDetail({ alert, onClose }) {
  if (!alert) return null;

  const { event, prediction } = alert;

  return (
    <div className="card alert-detail">
      <div className="card-header">
        <span>Alert Investigation</span>
        <button className="button button-secondary" onClick={onClose}>
          Close
        </button>
      </div>

      <div className="detail-section">
        <div className="section-title">Threat Assessment</div>
        <div className="threat-scores">
          <div className="score-item">
            <div className="score-label">Overall Threat Score</div>
            <div className="score-value large">
              {(prediction.threat_score * 100).toFixed(1)}%
            </div>
            <span className={`severity-badge severity-${prediction.severity}`}>
              {prediction.severity}
            </span>
          </div>

          <div className="score-grid">
            <div className="score-item small">
              <div className="score-label">ML Probability</div>
              <div className="score-value">{(prediction.threat_probability * 100).toFixed(1)}%</div>
            </div>
            <div className="score-item small">
              <div className="score-label">Anomaly Score</div>
              <div className="score-value">{(prediction.anomaly_score * 100).toFixed(1)}%</div>
            </div>
          </div>
        </div>
      </div>

      <div className="detail-section">
        <div className="section-title">Explanation</div>
        <div className="explanation-box">
          {prediction.explanation}
        </div>
      </div>

      <div className="detail-section">
        <div className="section-title">Top Contributing Features</div>
        <div className="features-list">
          {prediction.top_features.map((feat, idx) => (
            <div key={idx} className="feature-item">
              <div className="feature-header">
                <span className="feature-name">{feat.feature}</span>
                <span className={`feature-contribution ${feat.contribution}`}>
                  {feat.contribution === 'increases' ? '↑' : '↓'}
                </span>
              </div>
              <div className="feature-details">
                <span>Value: {feat.value.toFixed(4)}</span>
                <span>SHAP: {feat.shap_value.toFixed(4)}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="detail-section">
        <div className="section-title">Recommended Action</div>
        <div className="action-box">
          {prediction.recommended_action}
        </div>
      </div>

      <div className="detail-section">
        <div className="section-title">Event Details</div>
        <table className="details-table">
          <tbody>
            <tr>
              <td className="detail-label">Process</td>
              <td className="detail-value">{event.process_name}</td>
            </tr>
            <tr>
              <td className="detail-label">Parent Process</td>
              <td className="detail-value">{event.parent_process}</td>
            </tr>
            <tr>
              <td className="detail-label">Command Line</td>
              <td className="detail-value code">{event.command_line}</td>
            </tr>
            <tr>
              <td className="detail-label">User</td>
              <td className="detail-value">{event.user}</td>
            </tr>
            <tr>
              <td className="detail-label">Source IP</td>
              <td className="detail-value">{event.src_ip}</td>
            </tr>
            <tr>
              <td className="detail-label">Destination</td>
              <td className="detail-value">{event.dst_ip}:{event.dst_port}</td>
            </tr>
            <tr>
              <td className="detail-label">Network Traffic</td>
              <td className="detail-value">
                ↑ {event.bytes_sent} bytes / ↓ {event.bytes_recv} bytes
              </td>
            </tr>
            <tr>
              <td className="detail-label">Timestamp</td>
              <td className="detail-value">{event.timestamp}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default AlertDetail;
