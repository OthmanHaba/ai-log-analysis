/**
 * MITRE ATT&CK Heatmap Component
 * Visualizes detected techniques in a heatmap format
 */
import React, { useState, useEffect } from 'react';
import './AttackHeatmap.css';

// MITRE ATT&CK tactics and common techniques
const MITRE_TACTICS = [
  { id: 'TA0001', name: 'Initial Access', color: '#5794f2' },
  { id: 'TA0002', name: 'Execution', color: '#73bf69' },
  { id: 'TA0003', name: 'Persistence', color: '#fade2a' },
  { id: 'TA0004', name: 'Privilege Escalation', color: '#ff9830' },
  { id: 'TA0005', name: 'Defense Evasion', color: '#f2495c' },
  { id: 'TA0006', name: 'Credential Access', color: '#e02f44' },
  { id: 'TA0007', name: 'Discovery', color: '#b877d9' },
  { id: 'TA0008', name: 'Lateral Movement', color: '#56d9fe' },
  { id: 'TA0009', name: 'Collection', color: '#ff75a0' },
  { id: 'TA0011', name: 'Command and Control', color: '#ffb357' }
];

// Mapping techniques to tactics
const TECHNIQUE_MAPPING = {
  'T1059.001': { tactic: 'TA0002', name: 'PowerShell', description: 'PowerShell command execution' },
  'T1003': { tactic: 'TA0006', name: 'Credential Dumping', description: 'OS credential dumping' },
  'T1055': { tactic: 'TA0004', name: 'Process Injection', description: 'Process injection techniques' },
  'T1071': { tactic: 'TA0011', name: 'C2 Protocol', description: 'Application layer protocol for C2' },
  'T1053': { tactic: 'TA0003', name: 'Scheduled Task', description: 'Scheduled task/job creation' },
  'T1027': { tactic: 'TA0005', name: 'Obfuscation', description: 'Obfuscated files or information' },
  'T1105': { tactic: 'TA0011', name: 'Ingress Tool Transfer', description: 'Transfer tools to victim' },
  'T1086': { tactic: 'TA0002', name: 'PowerShell', description: 'PowerShell execution' },
  'T1047': { tactic: 'TA0002', name: 'WMI', description: 'Windows Management Instrumentation' },
  'T1021': { tactic: 'TA0008', name: 'Remote Services', description: 'Remote service access' },
  'T1078': { tactic: 'TA0001', name: 'Valid Accounts', description: 'Use of valid accounts' },
  'T1110': { tactic: 'TA0006', name: 'Brute Force', description: 'Brute force credential access' },
  'T1057': { tactic: 'TA0007', name: 'Process Discovery', description: 'Enumerate running processes' },
  'T1082': { tactic: 'TA0007', name: 'System Info Discovery', description: 'System information discovery' }
};

const AttackHeatmap = ({ alerts }) => {
  const [techniqueCount, setTechniqueCount] = useState({});
  const [selectedTactic, setSelectedTactic] = useState(null);

  useEffect(() => {
    // Count technique occurrences
    const counts = {};
    alerts.forEach(alert => {
      if (alert.predicted_technique && alert.predicted_technique !== 'unknown') {
        counts[alert.predicted_technique] = (counts[alert.predicted_technique] || 0) + 1;
      }
    });
    setTechniqueCount(counts);
  }, [alerts]);

  // Group techniques by tactic
  const tacticTechniques = {};
  Object.entries(techniqueCount).forEach(([technique, count]) => {
    const mapping = TECHNIQUE_MAPPING[technique];
    if (mapping) {
      if (!tacticTechniques[mapping.tactic]) {
        tacticTechniques[mapping.tactic] = [];
      }
      tacticTechniques[mapping.tactic].push({
        id: technique,
        name: mapping.name,
        description: mapping.description,
        count: count
      });
    }
  });

  // Get max count for heat scale
  const maxCount = Math.max(...Object.values(techniqueCount), 1);

  const getHeatColor = (count) => {
    const intensity = count / maxCount;
    if (intensity === 0) return '#18181b';
    if (intensity < 0.25) return 'rgba(87, 148, 242, 0.3)';
    if (intensity < 0.5) return 'rgba(255, 152, 48, 0.5)';
    if (intensity < 0.75) return 'rgba(255, 115, 131, 0.7)';
    return 'rgba(224, 47, 68, 0.9)';
  };

  const getTacticColor = (tacticId) => {
    const tactic = MITRE_TACTICS.find(t => t.id === tacticId);
    return tactic ? tactic.color : '#5794f2';
  };

  return (
    <div className="attack-heatmap">
      {/* Header */}
      <div className="heatmap-header">
        <div className="heatmap-title">MITRE ATT&CK Coverage</div>
        <div className="heatmap-legend">
          <span className="legend-item">
            <span className="legend-box" style={{ background: 'rgba(87, 148, 242, 0.3)' }}></span>
            Low
          </span>
          <span className="legend-item">
            <span className="legend-box" style={{ background: 'rgba(255, 152, 48, 0.5)' }}></span>
            Medium
          </span>
          <span className="legend-item">
            <span className="legend-box" style={{ background: 'rgba(255, 115, 131, 0.7)' }}></span>
            High
          </span>
          <span className="legend-item">
            <span className="legend-box" style={{ background: 'rgba(224, 47, 68, 0.9)' }}></span>
            Critical
          </span>
        </div>
      </div>

      {/* Tactics Grid */}
      <div className="tactics-grid">
        {MITRE_TACTICS.map(tactic => {
          const techniques = tacticTechniques[tactic.id] || [];
          const tacticTotal = techniques.reduce((sum, t) => sum + t.count, 0);

          return (
            <div
              key={tactic.id}
              className={`tactic-column ${selectedTactic === tactic.id ? 'selected' : ''}`}
              onClick={() => setSelectedTactic(selectedTactic === tactic.id ? null : tactic.id)}
            >
              {/* Tactic Header */}
              <div
                className="tactic-header"
                style={{ borderTopColor: getTacticColor(tactic.id) }}
              >
                <div className="tactic-name">{tactic.name}</div>
                <div className="tactic-count">{tacticTotal}</div>
              </div>

              {/* Techniques */}
              <div className="technique-list">
                {techniques.length > 0 ? (
                  techniques.map(tech => (
                    <div
                      key={tech.id}
                      className="technique-cell"
                      style={{ background: getHeatColor(tech.count) }}
                      title={`${tech.id}: ${tech.description} (${tech.count} detections)`}
                    >
                      <div className="technique-id">{tech.id}</div>
                      <div className="technique-name">{tech.name}</div>
                      <div className="technique-count">{tech.count}</div>
                    </div>
                  ))
                ) : (
                  <div className="no-techniques">No detections</div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Selected Tactic Details */}
      {selectedTactic && (
        <div className="tactic-details">
          <div className="details-header">
            {MITRE_TACTICS.find(t => t.id === selectedTactic)?.name} - Detected Techniques
          </div>
          <div className="details-content">
            {tacticTechniques[selectedTactic]?.map(tech => (
              <div key={tech.id} className="technique-detail">
                <div className="technique-detail-header">
                  <span className="technique-badge">{tech.id}</span>
                  <span className="technique-detail-name">{tech.name}</span>
                  <span className="detection-count">{tech.count} detections</span>
                </div>
                <div className="technique-description">{tech.description}</div>
              </div>
            )) || <div>No techniques detected for this tactic</div>}
          </div>
        </div>
      )}

      {/* Summary Stats */}
      <div className="heatmap-summary">
        <div className="summary-stat">
          <div className="summary-label">Unique Techniques</div>
          <div className="summary-value">{Object.keys(techniqueCount).length}</div>
        </div>
        <div className="summary-stat">
          <div className="summary-label">Total Detections</div>
          <div className="summary-value">
            {Object.values(techniqueCount).reduce((sum, count) => sum + count, 0)}
          </div>
        </div>
        <div className="summary-stat">
          <div className="summary-label">Tactics Covered</div>
          <div className="summary-value">{Object.keys(tacticTechniques).length}</div>
        </div>
      </div>
    </div>
  );
};

export default AttackHeatmap;
