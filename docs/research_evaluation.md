# Research Evaluation Framework

## 1. Research Objective
This M.Tech research investigation analyzes whether combining correlated SIEM/EDR endpoint telemetry with machine learning behavioral analysis outperforms classical isolated detection rules in identifying user security risk, and whether targeted risk-triggered awareness interventions produce measurable improvements in subsequent security behavior compared with generic scheduled training.

## 2. Experimental Paradigms
1. **Approach A (Rule-Based Only)**: Pure deterministic correlation rules and static factor weighting.
2. **Approach B (ML-Based Only)**: Unsupervised Isolation Forest anomaly detection based strictly on behavioral feature outlier thresholds.
3. **Approach C (Hybrid Proposed)**: Convex combination of rule factors ($\alpha=0.65$) and ML anomaly calibration ($\beta=0.35$).

## 3. Evaluation Metrics
- **Detection Precision & Recall**: $P = \frac{TP}{TP + FP}$, $R = \frac{TP}{TP + FN}$
- **F1-Score**: $F_1 = 2 \times \frac{P \times R}{P + R}$
- **False-Positive Rate**: $FPR = \frac{FP}{FP + TN}$
- **Detection Latency**: Milliseconds from event ingestion to incident correlation.
- **Educational Knowledge Retention**: Pre-intervention assessment scores versus post-intervention quiz completion rates.

## 4. Ethical & Data Protection Considerations
- Simulation scenarios use isolated research test domains (`example.test`) and synthetic hashes.
- Real malicious payloads or credentials must never be executed on monitored endpoints.
- User privacy is preserved by limiting audit retention to authorized SOC staff.

