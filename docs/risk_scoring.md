# Risk-Scoring Methodology & Hybrid Engine

## 1. Hybrid Risk Formula

The framework calculates an explainable risk score on a bounded 0 to 100 scale using a convex combination of pure rule-based factors and calibrated machine learning anomaly outputs:

$$
\text{Risk}_{\text{hybrid}} = \alpha \cdot \text{Score}_{\text{rule}} + \beta \cdot \text{Score}_{\text{ML}}
$$

where:
- $\alpha = 0.65$ (Weight assigned to deterministic rule evidence)
- $\beta = 0.35$ (Weight assigned to ML behavioral outlier evidence)
- $\alpha + \beta = 1.0$

If the ML model is offline, untrained, or artifact unavailable:
$$
\text{Risk}_{\text{final}} = \text{Score}_{\text{rule}} \quad (\text{Assessment Method} = \text{RULE\_ONLY})
$$

## 2. Rule Scoring Policy
Raw rule points are accumulated based on evidence factors:
- `FAILED_AUTH_SEQUENCE`: $+10.0$ to $+25.0$ pts (scaled by burst density)
- `AUTH_SUCCESS_AFTER_FAILS`: $+15.0$ pts
- `SUSPICIOUS_URL_ACCESS`: $+20.0$ pts
- `MALICIOUS_URL_CONFIRMED`: $+30.0$ pts
- `SUSPICIOUS_FILE_DOWNLOAD`: $+15.0$ pts
- `SUSPICIOUS_PROCESS_EXECUTION`: $+20.0$ pts
- `CONFIRMED_MALWARE_DETECTION`: $+35.0$ pts
- `UNUSUAL_LOGIN_CONTEXT`: $+5.0$ pts
- `REPEATED_SECURITY_INCIDENTS`: $+20.0$ pts

The raw score is bounded to $[0, 100]$:
$$
\text{Score}_{\text{rule}} = \min(\max(\sum \text{Points}, 0.0), 100.0)
$$

## 3. Calibrated ML Anomaly Score
Isolation Forest produces a continuous decision function $d(x)$ where positive values denote inliers and negative values indicate statistical outliers. The raw score is calibrated into a bounded $[0, 100]$ anomaly score:
$$
\text{Score}_{\text{ML}} = \text{clip}(50.0 - (d(x) \times 250.0), 0.0, 100.0)
$$

## 4. Configurable Risk Bands
- **LOW**: $0.0 \le \text{Score} < 25.0$
- **MEDIUM**: $25.0 \le \text{Score} < 50.0$
- **HIGH**: $50.0 \le \text{Score} < 75.0$
- **CRITICAL**: $75.0 \le \text{Score} \le 100.0$

