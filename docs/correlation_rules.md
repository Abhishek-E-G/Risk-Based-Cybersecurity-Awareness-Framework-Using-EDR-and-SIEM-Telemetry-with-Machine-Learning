# Event Correlation Rules (Rules A through G)

The Correlation Engine evaluates sliding time windows to detect compound multi-event threat patterns.

## Summary of Correlation Rules

### Rule A: Repeated Authentication Failures (`RULE_A_FAILED_AUTH`)
- **Condition**: $\ge 5$ failed authentication events within a 5-minute sliding window for the same user account or workstation.
- **Severity**: `MEDIUM`
- **Base Risk Contribution**: +15.0 pts
- **Target Awareness**: Authentication Security & MFA Hygiene.

### Rule B: Successful Authentication Following Failures (`RULE_B_SUCCESS_AFTER_FAILURES`)
- **Condition**: A successful login event occurring within 10 minutes following $\ge 3$ consecutive authentication failures.
- **Severity**: `MEDIUM`
- **Base Risk Contribution**: +20.0 pts
- **Target Awareness**: Credential Stuffing & Password Managers.

### Rule C: Authentication Anomaly + Flagged Web Activity (`RULE_C_AUTH_PLUS_WEB`)
- **Condition**: Repeated failed logins, followed by a successful login, followed within 15 minutes by access to a flagged or malicious URL.
- **Severity**: `HIGH`
- **Base Risk Contribution**: +35.0 pts
- **Target Awareness**: Spear-Phishing Recognition & Safe Browsing.

### Rule D: Suspicious Process Execution Following Download (`RULE_D_PROCESS_AFTER_DOWNLOAD`)
- **Condition**: File download or creation event followed within 15 minutes by process execution (e.g., cmd.exe, powershell.exe, or unknown executable).
- **Severity**: `HIGH`
- **Base Risk Contribution**: +40.0 pts
- **Target Awareness**: Malware Prevention & Safe Downloads.

### Rule E: High Density Endpoint Alert Cluster (`RULE_E_MULTIPLE_ENDPOINT_ALERTS`)
- **Condition**: $\ge 4$ distinct security alerts on a single host within 30 minutes.
- **Severity**: `HIGH`
- **Base Risk Contribution**: +30.0 pts
- **Target Awareness**: General Security Awareness & EDR Reporting.

### Rule F: Unusual Login Context (`RULE_F_UNUSUAL_LOGIN_CONTEXT`)
- **Condition**: Successful authentication between 00:00 and 05:00 UTC (off-hours) or from an unrecognized network subnet.
- **Severity**: `LOW`
- **Base Risk Contribution**: +10.0 pts
- **Target Awareness**: Credential Security & Travel Reporting.

### Rule G: Chronic Risky Security Behavior (`RULE_G_REPEATED_RISKY_BEHAVIOR`)
- **Condition**: User identity involved in $\ge 2$ distinct security incidents over a rolling 7-day period.
- **Severity**: `HIGH`
- **Base Risk Contribution**: +45.0 pts
- **Target Awareness**: Comprehensive Enterprise Security & Policy Review.

