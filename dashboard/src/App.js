import React, { useState, useEffect, useCallback } from 'react';
import './App.css';
import AlertFeed from './components/AlertFeed';
import AlertDetail from './components/AlertDetail';
import ModelMetrics from './components/ModelMetrics';
import TestPanel from './components/TestPanel';
import Header from './components/Header';

function App() {
  const [alerts, setAlerts] = useState([]);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [activeView, setActiveView] = useState('test'); // 'metrics' or 'test'
  const [stats, setStats] = useState({
    total_predictions: 0,
    total_threats: 0,
    active_connections: 0
  });
  const [ws, setWs] = useState(null);

  // Initialize WebSocket
  useEffect(() => {
    const connectWebSocket = () => {
      const websocket = new WebSocket('ws://localhost:8000/ws/alerts');

      websocket.onopen = () => {
        console.log('WebSocket connected');
      };

      websocket.onmessage = (event) => {
        const message = JSON.parse(event.data);
        if (message.type === 'new_alert') {
          setAlerts(prev => [message.data, ...prev].slice(0, 100)); // Keep last 100
        }
      };

      websocket.onerror = (error) => {
        console.error('WebSocket error:', error);
      };

      websocket.onclose = () => {
        console.log('WebSocket disconnected, reconnecting...');
        setTimeout(connectWebSocket, 3000);
      };

      setWs(websocket);
    };

    connectWebSocket();

    return () => {
      if (ws) ws.close();
    };
  }, []);

  // Fetch stats periodically
  useEffect(() => {
    const fetchStats = async () => {
      try {
        const response = await fetch('http://localhost:8000/stats');
        const data = await response.json();
        setStats(data);
      } catch (error) {
        console.error('Error fetching stats:', error);
      }
    };

    fetchStats();
    const interval = setInterval(fetchStats, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleAlertClick = (alert) => {
    setSelectedAlert(alert);
  };

  const handleCloseDetail = () => {
    setSelectedAlert(null);
  };

  return (
    <div className="App">
      <Header stats={stats} />

      <div className="main-container">
        <div className="left-panel">
          <AlertFeed
            alerts={alerts}
            onAlertClick={handleAlertClick}
            selectedAlert={selectedAlert}
          />
        </div>

        <div className="right-panel">
          {selectedAlert ? (
            <AlertDetail
              alert={selectedAlert}
              onClose={handleCloseDetail}
            />
          ) : (
            <>
              <div className="view-toggle">
                <button
                  className={`toggle-button ${activeView === 'test' ? 'active' : ''}`}
                  onClick={() => setActiveView('test')}
                >
                  🧪 Test Detection
                </button>
                <button
                  className={`toggle-button ${activeView === 'metrics' ? 'active' : ''}`}
                  onClick={() => setActiveView('metrics')}
                >
                  📊 Model Info
                </button>
              </div>

              {activeView === 'test' ? <TestPanel /> : <ModelMetrics />}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export default App;
