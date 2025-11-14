/**
 * Grafana-style Panel Component
 * Base component for all dashboard panels
 */
import React from 'react';
import './Panel.css';

const Panel = ({
  title,
  children,
  className = '',
  headerActions,
  height,
  loading = false,
  error = null
}) => {
  return (
    <div
      className={`grafana-panel ${className}`}
      style={{ height: height || 'auto' }}
    >
      {title && (
        <div className="grafana-panel-header">
          <div className="grafana-panel-title">{title}</div>
          {headerActions && (
            <div className="grafana-panel-actions">
              {headerActions}
            </div>
          )}
        </div>
      )}
      <div className="grafana-panel-content">
        {loading && (
          <div className="grafana-panel-loading">
            <div className="grafana-spinner"></div>
            <span>Loading...</span>
          </div>
        )}
        {error && (
          <div className="grafana-panel-error">
            <span className="error-icon">⚠️</span>
            <span>{error}</span>
          </div>
        )}
        {!loading && !error && children}
      </div>
    </div>
  );
};

export default Panel;
