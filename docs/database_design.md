# Database Design Specification

The CyberAware Framework utilizes a normalized schema implemented in PostgreSQL via Django ORM.

## Key Models & Relationships

### 1. `accounts.User` & `Department`
- Custom user model inheriting from `AbstractUser`.
- Roles: `SUPER_ADMIN`, `SECURITY_ADMIN`, `SECURITY_ANALYST`, `NORMAL_USER`.
- Foreign key to `Department` (UUID primary key).

### 2. `endpoints.Endpoint`
- Tracks monitored hosts (`hostname`, `agent_id`, `operating_system`, `ip_address`).
- Status: `ACTIVE`, `DISCONNECTED`, `NEVER_CONNECTED`, `PENDING`.
- Optional `assigned_user` foreign key.

### 3. `integrations.IntegrationConfiguration`
- Stores Wazuh API and Indexer connection parameters.
- Secrets referenced by environment variable key (`authentication_reference`), never plaintext.
- Status tracking: `CONNECTED`, `DISCONNECTED`, `ERROR`, `UNTESTED`.

### 4. `telemetry.SecurityEvent` & `SimulationRun`
- Normalized event representation (`source_type`, `source_event_id`, `event_timestamp`, `event_type`, `event_category`, `severity`, `process_name`, `url`, `file_path`, `is_simulated`).
- Deduplication enforced by `UniqueConstraint(fields=['source_type', 'source_event_id'])`.
- Foreign key to `SimulationRun` for synthetic experiment runs.

### 5. `incidents.SecurityIncident` & `IncidentEvent`
- Grouping of correlated events (`incident_key`, `correlation_rule`, `risk_score`, `rule_score`, `ml_anomaly_score`, `status`).
- Many-to-many relationship via `IncidentEvent` recording the event's `role_in_sequence` and `contribution_weight`.

### 6. `risk_engine.RiskFactor`, `RiskAssessment`, & `BehavioralBaseline`
- `RiskFactor`: Discrete point contributions (+10, +15, +30) with human-readable justifications.
- `RiskAssessment`: Historical assessment records capturing final `risk_score` [0-100], `risk_level` (LOW, MEDIUM, HIGH, CRITICAL), `assessment_method` (RULE_ONLY, HYBRID, ML_ONLY), and decision explanations.
- `BehavioralBaseline`: Tracks statistical baselines across rolling periods.

### 7. `ml_engine.ModelVersion` & `ModelEvaluation`
- `ModelVersion`: Records algorithm, hyperparameters, artifact path, and active production status.
- `ModelEvaluation`: Stores precision, recall, F1, false positive rate, confusion matrix, and score distributions.

### 8. `awareness.AwarenessCategory`, `AwarenessContent`, & `AwarenessAssignment`
- `AwarenessContent`: Educational curriculum text, difficulty, duration.
- `AwarenessAssignment`: Links user, triggering incident, assignment status (`ASSIGNED`, `IN_PROGRESS`, `COMPLETED`), and due dates.

### 9. `training.Quiz`, `Question`, `AnswerOption`, & `QuizAttempt`
- Complete quiz engine with server-side validation.
- Correct answers stored only on the server, never exposed in client payloads prior to submission.
- QuizAttempt records percentage score, passed status, and per-question attempt history.

### 10. `analytics.ResearchExperiment` & `audit.AuditLog`
- Records empirical experiment configurations and comparative benchmarks.
- AuditLog preserves an immutable trail of administrative actions.

