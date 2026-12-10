
DDoS Detection & SIEM Rule Export (CIC-DDoS2019)

Business Problem: Manually blocking IPs during volumetric and reflection DDoS floods is too slow, while black-box ML classifiers are hard for SOC teams to deploy or trust inside production SIEMs without interpretable detection thresholds.
How It Was Solved:
• Feature Selection & Leakage Audit (Preprocessing & Feature-Engineering): Reduced 77 flow features down to the top 20 using VarianceThreshold and ANOVA F-scores across 9,546 CIC-DDoS2019 records (Benign, LDAP, DrDoS_LDAP, NetBIOS). Audited per-feature separability (Packet Length Min AUC: 0.9998) to check for trivial dataset artifacts.
• Domain-Shift Stress Testing (Modelling): Benchmarked Decision Tree, XGBoost, and Linear SVM (0.9986 F1, 0.0017 FPR on standard split), then stress-tested generalization by training XGBoost strictly on Benign + LDAP and evaluating on unseen DrDoS_LDAP + NetBIOS attacks (0.941 F1).
• SHAP-to-SIEM Rule Translation (SHAP): Used SHAP beeswarm thresholds (Packet Length Min < 50, high Fwd Packets/s, UDP/LDAP protocol spikes) to export ready-to-deploy KQL and Sigma rules mapped to MITRE ATT&CK (T1498, T1498.001, T1498.002, T1499).

Sample Exported Detection Rule (KQL — Volumetric Packet Flood)

kusto
NetworkFlow
| where TimeGenerated > ago(5m)
| where Protocol in ("UDP", "LDAP")
| summarize AvgPacketSize = avg(PacketLengthMean), MinPacketLen = min(PacketLengthMin), TotalFlowBytes = sum(FlowBytesPerSec), FlowCount = count() by SrcIP, bin(TimeGenerated, 1m)
| where MinPacketLen < 50 and TotalFlowBytes > 1000000 and FlowCount > 500

## Visual Highlights

### Class Distribution
![Class Distribution](outputs/01_class_distribution.png)

### Top 20 Features
![Top 20 Features](outputs/04_top20_features.png)

### Correlation Heatmap
![Correlation Heatmap](outputs/05_correlation_heatmap.png)

### Confusion Matrix — XGBoost
![Confusion Matrix](outputs/08_confusion_matrix_xgb.png)

### SHAP Summary
![SHAP Summary](outputs/09_shap_summary.png)

### SHAP Beeswarm
![SHAP Beeswarm](outputs/10_shap_beeswarm.png)

---

## Dataset

**CIC-DDoS2019** — Canadian Institute for Cybersecurity  
Attack types: DNS, LDAP, MSSQL, NetBIOS, NTP, Portmap, SNMP, Syn, TFTP, UDP, UDPLag

---

## Tech Stack

- Python, Pandas, NumPy
- XGBoost, Scikit-learn
- SHAP, Matplotlib, Seaborn
- KQL, Sigma Rules, MITRE ATT&CK
