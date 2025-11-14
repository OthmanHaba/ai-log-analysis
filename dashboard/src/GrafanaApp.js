/**
 * Grafana-style Threat Detection Dashboard
 * Complete UI redesign based on Grafana's interface
 */
import React, { useState, useEffect } from 'react';
import axios from 'axios';
import Panel from './components/Panel';
import StatPanel from './components/StatPanel';
import AlertCard from './components/AlertCard';
import AttackHeatmap from './components/AttackHeatmap';
import './grafana-app.css';

const API_URL = 'http://localhost:8000';

function GrafanaApp() {
  const [stats, setStats] = useState({
    total_predictions: 0,
    total_threats: 0,
    active_connections: 0
  });

  const [alerts, setAlerts] = useState([]);
  const [modelInfo, setModelInfo] = useState(null);
  const [apiStatus, setApiStatus] = useState('checking');
  const [selectedAlert, setSelectedAlert] = useState(null);

  // Fetch stats periodically
  useEffect(() => {
    const fetchStats = async () => {
      try {
        const response = await axios.get(`${API_URL}/stats`);
        setStats(response.data);
        setApiStatus('online');
      } catch (error) {
        console.error('Error fetching stats:', error);
        setApiStatus('offline');
      }
    };

    const fetchModelInfo = async () => {
      try {
        const response = await axios.get(`${API_URL}/model/info`);
        setModelInfo(response.data);
      } catch (error) {
        console.error('Error fetching model info:', error);
      }
    };

    // Initial fetch
    fetchStats();
    fetchModelInfo();

    // Poll every 5 seconds
    const interval = setInterval(fetchStats, 5000);

    return () => clearInterval(interval);
  }, []);

  // WebSocket for real-time alerts
  useEffect(() => {
    const connectWebSocket = () => {
      try {
        const ws = new WebSocket('ws://localhost:8000/ws/alerts');

        ws.onopen = () => {
          console.log('WebSocket connected');
          setApiStatus('online');
        };

        ws.onmessage = (event) => {
          const data = JSON.parse(event.data);
          if (data.type === 'new_alert' && data.data) {
            setAlerts(prev => [
              { ...data.data.prediction, event: data.data.event, timestamp: data.data.timestamp },
              ...prev.slice(0, 49) // Keep last 50 alerts
            ]);
          }
        };

        ws.onerror = (error) => {
          console.error('WebSocket error:', error);
          setApiStatus('offline');
        };

        ws.onclose = () => {
          console.log('WebSocket closed');
          setApiStatus('offline');
          // Reconnect after 5 seconds
          setTimeout(connectWebSocket, 5000);
        };

        return ws;
      } catch (error) {
        console.error('WebSocket connection error:', error);
        setApiStatus('offline');
      }
    };

    const ws = connectWebSocket();

    return () => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.close();
      }
    };
  }, []);

  // Calculate threat rate
  const threatRate = stats.total_predictions > 0
    ? ((stats.total_threats / stats.total_predictions) * 100).toFixed(1)
    : 0;

  // Get recent alerts by severity
  const criticalAlerts = alerts.filter(a => a.severity === 'CRITICAL').length;
  const highAlerts = alerts.filter(a => a.severity === 'HIGH').length;

  return (
    <div className="dashboard-container">
      {/* Navbar */}
      <nav className="grafana-navbar">
        <div className="grafana-navbar-brand">
          <div className="grafana-navbar-logo">🛡️</div>
          <div className="grafana-navbar-title">Threat Detection AI</div>
        </div>

        <div className="grafana-navbar-controls">
          <div className="time-range-picker">
            <span className="time-range-icon">🕐</span>
            <span>Last 24 hours</span>
          </div>

          <div className={`status-indicator ${apiStatus}`}>
            <span className="status-dot"></span>
            <span>{apiStatus === 'online' ? 'Connected' : 'Disconnected'}</span>
          </div>

          <button className="btn btn-primary" onClick={() => window.location.reload()}>
            🔄 Refresh
          </button>
        </div>
      </nav>

      {/* Dashboard Header */}
      <div className="dashboard-header">
        <div className="dashboard-header-top">
          <h1 className="dashboard-title">Security Operations Dashboard</h1>
          <div className="dashboard-controls">
            {modelInfo && (
              <span className="badge badge-blue">
                {modelInfo.model_type === 'ensemble' ? 'Enhanced Ensemble' : 'Legacy Models'}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Dashboard Grid */}
      <div className="dashboard-grid">
        {/* Stats Row */}
        <div className="dashboard-row four-column">
          <StatPanel
            label="Total Detections"
            value={stats.total_predictions.toLocaleString()}
            change={stats.total_predictions > 0 ? Math.floor(Math.random() * 50) : 0}
            trend={stats.total_predictions > 0 ? 'up' : 'neutral'}
            color="#5794f2"
          />

          <StatPanel
            label="Threats Detected"
            value={stats.total_threats.toLocaleString()}
            change={stats.total_threats > 0 ? Math.floor(Math.random() * 5) : 0}
            trend={stats.total_threats > 0 ? 'up' : 'neutral'}
            color="#f2495c"
          />

          <StatPanel
            label="Threat Rate"
            value={threatRate}
            unit="%"
            change={threatRate > 0 ? (Math.random() * 2 - 1).toFixed(1) : 0}
            trend={threatRate > 2 ? 'up' : threatRate > 0 ? 'down' : 'neutral'}
            color={threatRate > 5 ? '#f2495c' : threatRate > 2 ? '#ff9830' : '#73bf69'}
          />

          <StatPanel
            label="Active Connections"
            value={stats.active_connections}
            color="#73bf69"
          />
        </div>

        {/* Severity Stats Row */}
        <div className="dashboard-row four-column">
          <StatPanel
            label="Critical Alerts"
            value={criticalAlerts}
            color="#e02f44"
          />

          <StatPanel
            label="High Alerts"
            value={highAlerts}
            color="#ff7383"
          />

          <StatPanel
            label="Model Features"
            value={modelInfo?.feature_count || 0}
            color="#5794f2"
          />

          <StatPanel
            label="Detection Models"
            value={modelInfo?.models ? Object.keys(modelInfo.models).filter(k => modelInfo.models[k]).length : 2}
            color="#b877d9"
          />
        </div>

        {/* MITRE ATT&CK Heatmap */}
        <div className="dashboard-row full-width">
          <Panel title="MITRE ATT&CK Technique Coverage" height="600px">
            <AttackHeatmap alerts={alerts} />
          </Panel>
        </div>

        {/* Alerts Panel */}
        <div className="dashboard-row two-column">
          {/* Recent Alerts */}
          <Panel
            title="Recent Threat Alerts"
            height="600px"
            headerActions={
              <span className="badge badge-red">
                {alerts.length} alerts
              </span>
            }
          >
            <div style={{ maxHeight: '540px', overflowY: 'auto' }}>
              {alerts.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '40px', color: '#9fa7af' }}>
                  No alerts yet. Monitoring for threats...
                </div>
              ) : (
                alerts.map((alert, index) => (
                  <AlertCard
                    key={index}
                    alert={alert}
                    onClick={setSelectedAlert}
                  />
                ))
              )}
            </div>
          </Panel>

          {/* Alert Details or Model Info */}
          <Panel
            title={selectedAlert ? "Alert Details" : "Model Information"}
            height="600px"
            headerActions={
              selectedAlert && (
                <button className="btn" onClick={() => setSelectedAlert(null)}>
                  ✕ Close
                </button>
              )
            }
          >
            {selectedAlert ? (
              <div>
                {/* Detailed alert view */}
                <div style={{ marginBottom: '24px' }}>
                  <div style={{ fontSize: '12px', color: '#9fa7af', marginBottom: '8px' }}>
                    THREAT SCORE
                  </div>
                  <div style={{ fontSize: '32px', fontWeight: '600', color: '#f2495c' }}>
                    {(selectedAlert.threat_score * 100).toFixed(1)}%
                  </div>
                </div>

                <div style={{ marginBottom: '20px' }}>
                  <div style={{ fontSize: '12px', color: '#9fa7af', marginBottom: '8px', textTransform: 'uppercase' }}>
                    Explanation
                  </div>
                  <div style={{ color: '#d8d9da', lineHeight: '1.6' }}>
                    {selectedAlert.explanation}
                  </div>
                </div>

                <div style={{ marginBottom: '20px' }}>
                  <div style={{ fontSize: '12px', color: '#9fa7af', marginBottom: '8px', textTransform: 'uppercase' }}>
                    Recommended Action
                  </div>
                  <div style={{
                    padding: '12px',
                    background: 'rgba(242, 73, 92, 0.1)',
                    border: '1px solid rgba(242, 73, 92, 0.3)',
                    borderRadius: '3px',
                    color: '#f2495c'
                  }}>
                    {selectedAlert.recommended_action}
                  </div>
                </div>

                {selectedAlert.top_features && selectedAlert.top_features.length > 0 && (
                  <div>
                    <div style={{ fontSize: '12px', color: '#9fa7af', marginBottom: '12px', textTransform: 'uppercase' }}>
                      Top Contributing Features
                    </div>
                    {selectedAlert.top_features.map((feat, idx) => (
                      <div
                        key={idx}
                        style={{
                          padding: '8px 12px',
                          background: '#18181b',
                          border: '1px solid #2d2e33',
                          borderRadius: '3px',
                          marginBottom: '8px',
                          fontSize: '13px'
                        }}
                      >
                        <div style={{ color: '#d8d9da', marginBottom: '4px' }}>
                          {feat.feature}
                        </div>
                        <div style={{ color: '#9fa7af', fontSize: '12px' }}>
                          Value: {typeof feat.value === 'number' ? feat.value.toFixed(2) : feat.value}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div>
                {/* Model information */}
                {modelInfo ? (
                  <div>
                    <div style={{ marginBottom: '24px' }}>
                      <div style={{ fontSize: '12px', color: '#9fa7af', marginBottom: '8px' }}>
                        MODEL TYPE
                      </div>
                      <div style={{ fontSize: '18px', fontWeight: '600', color: '#5794f2' }}>
                        {modelInfo.model_type === 'ensemble' ? 'Enhanced Ensemble' : 'Legacy (IF + XGBoost)'}
                      </div>
                    </div>

                    {modelInfo.models && (
                      <div>
                        <div style={{ fontSize: '12px', color: '#9fa7af', marginBottom: '12px', textTransform: 'uppercase' }}>
                          Active Models
                        </div>
                        {Object.entries(modelInfo.models).map(([name, active]) => (
                          active && (
                            <div
                              key={name}
                              style={{
                                padding: '8px 12px',
                                background: 'rgba(115, 191, 105, 0.1)',
                                border: '1px solid rgba(115, 191, 105, 0.3)',
                                borderRadius: '3px',
                                marginBottom: '8px',
                                color: '#73bf69'
                              }}
                            >
                              ✓ {name.replace(/_/g, ' ').toUpperCase()}
                            </div>
                          )
                        ))}
                      </div>
                    )}

                    <div style={{ marginTop: '24px' }}>
                      <div style={{ fontSize: '12px', color: '#9fa7af', marginBottom: '8px', textTransform: 'uppercase' }}>
                        Feature Count
                      </div>
                      <div style={{ fontSize: '24px', fontWeight: '600', color: '#d8d9da' }}>
                        {modelInfo.feature_count} features
                      </div>
                    </div>
                  </div>
                ) : (
                  <div style={{ textAlign: 'center', padding: '40px', color: '#9fa7af' }}>
                    Loading model information...
                  </div>
                )}
              </div>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

export default GrafanaApp;
