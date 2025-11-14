import React, { useState, useEffect } from 'react';
import './ModelMetrics.css';

function ModelMetrics() {
  const [modelInfo, setModelInfo] = useState(null);
  const [metrics, setMetrics] = useState(null);

  useEffect(() => {
    // Fetch model info
    fetch('http://localhost:8000/model/info')
      .then(res => res.json())
      .then(data => setModelInfo(data))
      .catch(console.error);

    // Fetch metrics if available
    fetch('http://localhost:8000/models/metrics.json')
      .then(res => res.json())
      .then(data => setMetrics(data))
      .catch(() => {}); // Metrics might not exist yet
  }, []);

  return (
    <div className="card model-metrics">
      <div className="card-header">
        <span>Model Information</span>
      </div>

      {modelInfo && (
        <>
          <div className="detail-section">
            <div className="section-title">Deployed Models</div>
            <div className="model-list">
              <div className="model-item">
                <div className="model-name">Isolation Forest</div>
                <div className="model-desc">Unsupervised anomaly detection</div>
                <div className="model-param">
                  Estimators: {modelInfo.models.isolation_forest.n_estimators}
                </div>
              </div>

              <div className="model-item">
                <div className="model-name">XGBoost Classifier</div>
                <div className="model-desc">Supervised threat classification</div>
                <div className="model-param">
                  Estimators: {modelInfo.models.xgboost.n_estimators} |
                  Max Depth: {modelInfo.models.xgboost.max_depth}
                </div>
              </div>
            </div>
          </div>

          <div className="detail-section">
            <div className="section-title">Feature Engineering</div>
            <div className="info-box">
              <strong>{modelInfo.feature_count}</strong> features extracted from security logs
            </div>
          </div>

          {metrics && metrics.results && (
            <div className="detail-section">
              <div className="section-title">Model Performance</div>

              {metrics.results.xgboost && (
                <div className="metrics-grid">
                  <div className="metric-card">
                    <div className="metric-value">
                      {(metrics.results.xgboost.auc_roc * 100).toFixed(1)}%
                    </div>
                    <div className="metric-label">AUC-ROC</div>
                  </div>

                  <div className="metric-card">
                    <div className="metric-value">
                      {(metrics.results.xgboost.avg_precision * 100).toFixed(1)}%
                    </div>
                    <div className="metric-label">Avg Precision</div>
                  </div>
                </div>
              )}

              <div className="dataset-info">
                <div>Training samples: {metrics.train_size?.toLocaleString()}</div>
                <div>Test samples: {metrics.test_size?.toLocaleString()}</div>
              </div>
            </div>
          )}
        </>
      )}

      <div className="detail-section">
        <div className="section-title">Detection Capabilities</div>
        <div className="capabilities-list">
          <div className="capability-item">
            <span className="capability-icon">⚡</span>
            <span>Real-time event analysis</span>
          </div>
          <div className="capability-item">
            <span className="capability-icon">🔍</span>
            <span>MITRE ATT&CK mapping</span>
          </div>
          <div className="capability-item">
            <span className="capability-icon">🧠</span>
            <span>ML-powered anomaly detection</span>
          </div>
          <div className="capability-item">
            <span className="capability-icon">📊</span>
            <span>SHAP explainability</span>
          </div>
          <div className="capability-item">
            <span className="capability-icon">🎯</span>
            <span>Supervised classification</span>
          </div>
        </div>
      </div>
    </div>
  );
}

export default ModelMetrics;
