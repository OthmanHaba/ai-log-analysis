# 🧪 Testing Guide - Dashboard Test Panel

## Overview

The dashboard now includes an **interactive Test Panel** where you can submit test events and see real-time threat predictions with full SHAP explanations!

---

## 🎯 How to Access

1. **Open Dashboard**: http://localhost:3001

2. **Switch to Test Panel**: Click the **"🧪 Test Detection"** button in the right panel

3. **Select a Test Scenario** and click **"🚀 Run Detection"**

---

## 📋 Pre-built Test Scenarios

### 🔴 **Malicious Scenarios**

#### 1. Malicious PowerShell
- **What**: PowerShell spawned from Microsoft Word with base64 encoding
- **Technique**: T1059.001 (PowerShell Execution)
- **Expected Result**: HIGH or CRITICAL severity
- **Key Indicators**:
  - Suspicious parent-child relationship (winword.exe → powershell.exe)
  - Base64 encoding detected
  - Uncommon destination port (4444)

#### 2. Credential Dumping
- **What**: Suspicious lsass.exe memory dump attempt
- **Technique**: T1003 (Credential Dumping)
- **Expected Result**: HIGH or CRITICAL severity
- **Key Indicators**:
  - rundll32.exe with MiniDump
  - SMB traffic (port 445)
  - Admin user context

#### 3. C2 Beaconing
- **What**: Suspicious outbound connection to uncommon port
- **Technique**: T1071 (C2 Communication)
- **Expected Result**: MEDIUM to HIGH severity
- **Key Indicators**:
  - External destination IP
  - Uncommon port (8888)
  - curl command with suspicious domain

### 🟢 **Benign Scenarios**

#### 4. Benign Chrome
- **What**: Normal Chrome browser launch
- **Expected Result**: LOW or INFO severity
- **Key Indicators**:
  - Normal parent (explorer.exe)
  - Common port (443)
  - Trusted destination (8.8.8.8)

#### 5. Benign System Update
- **What**: Legitimate Windows update process
- **Expected Result**: LOW or INFO severity
- **Key Indicators**:
  - System process (svchost.exe)
  - SYSTEM user
  - Microsoft IP range

### ✏️ **Custom Event**

Create your own security event with custom values:
- Process name
- Parent process
- Command line
- User
- IP addresses
- Ports
- Traffic volume

---

## 📊 Understanding the Results

### Prediction Response

When you click "Run Detection", you'll see:

#### 1. **Threat Score** (0-100%)
- Combined score from both ML models
- 60% XGBoost + 40% Isolation Forest
- Higher = more suspicious

#### 2. **Severity Levels**
- **CRITICAL** (≥90%): Immediate action required
- **HIGH** (≥70%): Urgent investigation
- **MEDIUM** (≥50%): Investigate within 24h
- **LOW** (≥30%): Monitor
- **INFO** (<30%): Normal activity

#### 3. **Component Scores**
- **ML Probability**: XGBoost classifier confidence
- **Anomaly Score**: Isolation Forest outlier score
- **Is Threat**: Binary yes/no decision

#### 4. **Explanation**
Human-readable explanation of why the event was flagged:
- "Alert triggered due to: suspicious_parent_child is suspicious, has_base64 is suspicious"

#### 5. **Recommended Action**
Specific next steps based on severity:
- CRITICAL: "Isolate host, kill process, investigate"
- HIGH: "Review alert, validate with analyst, contain if confirmed"
- etc.

#### 6. **Top Contributing Features (SHAP)**
Shows the 5 most important features that influenced the prediction:

**For each feature:**
- **Name**: e.g., "suspicious_parent_child"
- **Value**: Actual value (0 or 1, numeric, etc.)
- **SHAP Value**: How much it contributed to the prediction
- **Direction**: ↑ increases threat or ↓ decreases threat

**Example:**
```
suspicious_parent_child
Value: 1.0000
↑ increases (SHAP: 0.4500)
```

This means the suspicious parent-child relationship added 0.45 to the threat score.

---

## 🎮 Step-by-Step Testing

### Test 1: Malicious Event

1. Click **"🔴 Malicious PowerShell"**
2. Click **"🚀 Run Detection"**
3. Wait 1-2 seconds
4. **Observe**:
   - Threat Score: ~80-95%
   - Severity: HIGH or CRITICAL
   - Is Threat: ⚠️ YES
   - Top features showing "suspicious_parent_child" and "has_base64"

### Test 2: Benign Event

1. Click **"🟢 Benign Chrome"**
2. Click **"🚀 Run Detection"**
3. **Observe**:
   - Threat Score: ~5-20%
   - Severity: LOW or INFO
   - Is Threat: ✅ NO
   - Normal features contributing

### Test 3: Custom Event

1. Click **"✏️ Custom Event"**
2. Fill in fields:
   ```
   Process: cmd.exe
   Parent: winword.exe
   Command: cmd.exe /c whoami
   User: alice
   Source IP: 10.0.1.100
   Dest IP: 8.8.8.8
   Port: 80
   ```
3. Click **"🚀 Run Detection"**
4. Analyze the results

---

## 🔍 What to Look For

### Malicious Events Should Show:

✅ **High Threat Score** (>70%)
✅ **HIGH or CRITICAL Severity**
✅ **Is Threat: YES**
✅ **Suspicious Features**:
   - `suspicious_parent_child = 1`
   - `has_base64 = 1`
   - `has_hidden = 1`
   - `is_night = 1` (if tested at night)
   - `dst_port` unusual values

### Benign Events Should Show:

✅ **Low Threat Score** (<30%)
✅ **LOW or INFO Severity**
✅ **Is Threat: NO**
✅ **Normal Features**:
   - `is_business_hours = 1`
   - `is_common_port = 1`
   - `suspicious_parent_child = 0`

---

## 💡 Tips & Tricks

### Understanding SHAP Values

- **Positive SHAP** (red ↑): Feature increases threat score
- **Negative SHAP** (green ↓): Feature decreases threat score
- **Magnitude**: How strong the contribution is

**Example Interpretation:**
```
Feature: suspicious_parent_child
Value: 1.0
SHAP: +0.45 (↑ increases)
```
→ This feature alone added 45% confidence that this is a threat!

### Testing Edge Cases

Try these custom scenarios:

**1. PowerShell at Night**
- Process: powershell.exe
- Time: Set timestamp to 2AM
- Should get higher score due to `is_night` feature

**2. System Process from User**
- Process: svchost.exe
- User: alice (not SYSTEM)
- Should flag `system_process_user_context`

**3. High Port Beaconing**
- Process: chrome.exe
- Dest Port: 8888, 9999, or 4444
- Should flag unusual ports

---

## 📈 Comparing Results

Run the same scenario multiple times:
- Results should be **consistent** (same threat score each time)
- Only timestamp changes
- This validates model stability

Compare similar scenarios:
- **PowerShell from Word** vs **PowerShell from Explorer**
  - Word parent should have much higher score

- **Chrome to 8.8.8.8:443** vs **Chrome to random IP:8888**
  - Port 8888 should score higher

---

## 🚨 Troubleshooting

### "Error: API error: 500"
- API may still be training models
- Check: `docker-compose logs api`
- Wait 30 seconds and try again

### "Error: Failed to fetch"
- Dashboard can't reach API
- Check: `curl http://localhost:8000/health`
- Restart containers: `docker-compose restart`

### Results seem wrong
- Check model metrics: Switch to "📊 Model Info" tab
- Review training results in logs
- Models are trained on synthetic data (may differ from your expectations)

---

## 🎓 Learning Exercises

### Exercise 1: Find the Threshold
Test multiple scenarios and find the threat score threshold where the system switches from benign to malicious.

### Exercise 2: Feature Engineering
Look at which features contribute most:
- Are they the ones you'd expect?
- Can you think of features that should be added?

### Exercise 3: Attack Simulation
Create custom events simulating these attacks:
- **Pass-the-Hash**: unusual admin logins
- **Data Exfiltration**: large outbound traffic
- **Lateral Movement**: admin$ share access

### Exercise 4: False Positive Analysis
Find benign scenarios that get flagged:
- Why were they flagged?
- What features triggered the alert?
- How could the model be improved?

---

## 📊 Real-World Usage

In a production environment, this test panel would be used for:

1. **Analyst Training**: Help SOC analysts understand ML decisions
2. **Model Validation**: Test model behavior on known good/bad events
3. **Rule Tuning**: Adjust thresholds based on false positive rates
4. **Incident Recreation**: Reproduce detected threats for investigation
5. **Documentation**: Generate examples for runbooks

---

## 🎯 Next Steps

After testing in the dashboard:

1. **Review Model Performance**: Check the "📊 Model Info" tab
2. **See Real Alerts**: Try sending events via API (they'll appear in alert feed)
3. **Investigate Threats**: Click any alert to see full investigation panel
4. **Build Custom Scenarios**: Create your own test cases based on your environment

---

## 📚 Additional Resources

- **README.md**: Complete system documentation
- **IMPLEMENTATION.md**: Technical deep dive
- **SETUP_COMPLETE.md**: Setup guide and access points
- **API Docs**: http://localhost:8000/docs

---

**Happy Testing!** 🚀🔒

Test different scenarios, understand the ML predictions, and see how the threat detection AI makes decisions!
