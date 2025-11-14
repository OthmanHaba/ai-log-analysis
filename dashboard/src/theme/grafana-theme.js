/**
 * Grafana-inspired Dark Theme Configuration
 * Based on Grafana's signature dark theme colors and styling
 */

export const grafanaTheme = {
  // Background colors
  colors: {
    // Primary backgrounds
    bodyBg: '#0b0c0e',           // Main background (darkest)
    panelBg: '#181b1f',          // Panel background
    pageHeaderBg: '#18181b',      // Header background

    // Borders and dividers
    border1: '#212124',
    border2: '#2d2e33',
    border3: '#3d3e42',

    // Text colors
    textPrimary: '#d8d9da',      // Primary text
    textSecondary: '#9fa7af',    // Secondary/muted text
    textDisabled: '#6e7681',     // Disabled text
    textLink: '#5794f2',         // Link blue

    // State colors
    success: '#73bf69',          // Green
    warning: '#ff9830',          // Orange
    error: '#f2495c',            // Red
    info: '#5794f2',             // Blue
    critical: '#e02f44',         // Critical red

    // Severity colors (for threat levels)
    severity: {
      critical: '#e02f44',
      high: '#ff7383',
      medium: '#ff9830',
      low: '#ffb357',
      info: '#5794f2'
    },

    // Chart/visualization colors
    chart: {
      blue: '#5794f2',
      green: '#73bf69',
      yellow: '#fade2a',
      red: '#f2495c',
      purple: '#b877d9',
      orange: '#ff9830',
      cyan: '#56d9fe',
      pink: '#ff75a0'
    },

    // Hover states
    hoverBg: '#1e2023',
    hoverBorder: '#464c54',

    // Selected/Active states
    selectedBg: '#1a2024',
    activeBorder: '#5794f2',

    // Input backgrounds
    inputBg: '#18181b',
    inputBorder: '#2d2e33',
    inputBorderHover: '#464c54',
    inputBorderFocus: '#5794f2',
  },

  // Typography
  typography: {
    fontFamily: "'Roboto', 'Helvetica Neue', Arial, sans-serif",
    fontFamilyMono: "'Roboto Mono', monospace",

    fontSize: {
      xs: '11px',
      sm: '12px',
      md: '14px',
      lg: '16px',
      xl: '18px',
      xxl: '24px'
    },

    fontWeight: {
      light: 300,
      regular: 400,
      medium: 500,
      semibold: 600,
      bold: 700
    },

    lineHeight: {
      xs: 1.1,
      sm: 1.3,
      md: 1.5,
      lg: 1.7
    }
  },

  // Spacing (based on 8px grid)
  spacing: {
    xxs: '2px',
    xs: '4px',
    sm: '8px',
    md: '12px',
    lg: '16px',
    xl: '24px',
    xxl: '32px',
    xxxl: '48px'
  },

  // Border radius
  borderRadius: {
    sm: '2px',
    md: '3px',
    lg: '4px'
  },

  // Shadows
  shadows: {
    sm: '0 1px 2px rgba(0, 0, 0, 0.3)',
    md: '0 4px 8px rgba(0, 0, 0, 0.4)',
    lg: '0 8px 16px rgba(0, 0, 0, 0.5)',
    panel: '0 0 20px rgba(0, 0, 0, 0.5)'
  },

  // Transitions
  transitions: {
    fast: '0.1s ease',
    normal: '0.2s ease',
    slow: '0.3s ease'
  },

  // Z-index layers
  zIndex: {
    dropdown: 1000,
    modal: 1100,
    tooltip: 1200,
    notification: 1300
  }
};

export default grafanaTheme;
