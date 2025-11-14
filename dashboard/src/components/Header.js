import React from 'react';
import './Header.css';

function Header({ stats }) {
  return (
    <header className="header">
      <div className="header-content">
        <div className="header-left">
          <h1 className="header-title">Threat Detection AI</h1>
          <span className="header-subtitle">Real-time Security Monitoring</span>
        </div>

        <div className="header-stats">
          <div className="stat-box">
            <div className="stat-value">{stats.total_predictions || 0}</div>
            <div className="stat-label">Total Events</div>
          </div>

          <div className="stat-box threat-stat">
            <div className="stat-value">{stats.total_threats || 0}</div>
            <div className="stat-label">Threats Detected</div>
          </div>

          <div className="stat-box">
            <div className="stat-value">{stats.active_connections || 0}</div>
            <div className="stat-label">Active Connections</div>
          </div>
        </div>
      </div>
    </header>
  );
}

export default Header;
