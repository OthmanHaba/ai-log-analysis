/**
 * Main entry point for Grafana-style Dashboard
 */
import React from 'react';
import ReactDOM from 'react-dom/client';
import GrafanaApp from './GrafanaApp';

const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(
  <React.StrictMode>
    <GrafanaApp />
  </React.StrictMode>
);
