# Machine Learning Pipeline Specification

## 1. Objectives & Algorithm
The `ml_engine` trains an **Isolation Forest** (from `scikit-learn`) to isolate behavioral outliers without requiring expensive manual incident labelling for model fitting. Anomaly detection serves to surface novel or subtle multi-feature deviations that escape rigid boolean rules.

## 2. Standardized 12-Dimensional Feature Schema (`v1_12features`)
Features are computed over sliding observational windows:
1. `failed_login_count`: Total failed authentication events.
2. `successful_login_count`: Total successful authentication events.
3. `ratio_failed_to_successful`: Ratio of failed to successful logins.
4. `auth_failures_5min`: Maximum burst of authentication failures within 5 minutes.
5. `off_hours_login_indicator`: Binary flag ($1.0$ if activity between 00:00 and 05:00 UTC, else $0.0$).
6. `unique_endpoints_used`: Count of distinct workstations involved.
7. `network_connection_count`: Number of network connection events.
8. `dns_or_url_alert_count`: Number of web browsing and DNS alert events.
9. `suspicious_process_count`: Count of process creation events.
10. `suspicious_file_count`: Count of file creation or download events.
11. `edr_alert_count`: Count of HIGH or CRITICAL severity alerts.
12. `distinct_event_categories`: Count of unique event categories observed.

## 3. Training & Validation Workflow
- Training data is partitioned into an 80% train split and 20% test split.
- `ModelVersion` tracks algorithm, parameters, sample count, schema version, and filesystem artifact path.
- `ModelEvaluation` records precision, recall, F1-score, false-positive rate, confusion matrix, and anomaly score distribution.
- Model artifacts are serialized with `joblib` and persisted securely in `ml_engine/models/artifacts/`.

## 4. CLI Commands
```bash
# Train and activate model
python manage.py train_anomaly_model --version 1.0.0 --contamination 0.05 --estimators 150 --seed 42

# Evaluate active model metrics
python manage.py evaluate_anomaly_model

# Display active models inventory
python manage.py show_model_status
```

