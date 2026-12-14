# Risk-Based Cybersecurity Awareness Framework Using EDR and SIEM Telemetry with Machine Learning

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/)
[![Django 4.2 LTS](https://img.shields.io/badge/django-4.2%20LTS-green.svg)](https://www.djangoproject.com/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Scikit--Learn%20Isolation%20Forest-orange.svg)](https://scikit-learn.org/)
[![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL%2015-blue.svg)](https://www.postgresql.org/)
[![Celery](https://img.shields.io/badge/tasks-Celery%20%2B%20Redis-red.svg)](https://docs.celeryq.dev/)
[![Wazuh SIEM](https://img.shields.io/badge/SIEM-Wazuh%204.x-purple.svg)](https://wazuh.com/)

---

## Table of Contents
1. [Project Overview](#1-project-overview)
2. [Problem Statement](#2-problem-statement)
3. [Objectives](#3-objectives)
4. [Research Contribution](#4-research-contribution)
5. [System Architecture](#5-system-architecture)
6. [Technology Stack](#6-technology-stack)
7. [Prerequisites](#7-prerequisites)
8. [Local Setup](#8-local-setup)
9. [PostgreSQL Configuration](#9-postgresql-configuration)
10. [Environment Variables](#10-environment-variables)
11. [Database Migrations](#11-database-migrations)
12. [Superuser and User Roles Creation](#12-superuser-and-user-roles-creation)
13. [Starting Django](#13-starting-django)
14. [Starting Celery and Redis](#14-starting-celery-and-redis)
15. [Wazuh Integration Setup](#15-wazuh-integration-setup)
16. [Sysmon Configuration Prerequisites](#16-sysmon-configuration-prerequisites)
17. [SIEM Permissions & Least Privilege](#17-siem-permissions--least-privilege)
18. [Event Normalization Pipeline](#18-event-normalization-pipeline)
19. [Correlation Rules (Rules A through G)](#19-correlation-rules-rules-a-through-g)
20. [Risk-Scoring Methodology & Hybrid Formula](#20-risk-scoring-methodology--hybrid-formula)
21. [ML Feature Engineering (12-Dimensional Schema)](#21-ml-feature-engineering-12-dimensional-schema)
22. [ML Training and Evaluation Commands](#22-ml-training-and-evaluation-commands)
23. [Awareness Recommendation Mapping](#23-awareness-recommendation-mapping)
24. [Research Simulation Commands (Scenarios 1 through 7)](#24-research-simulation-commands-scenarios-1-through-7)
25. [Dashboard Usage & SOC Views](#25-dashboard-usage--soc-views)
26. [Automated Testing](#26-automated-testing)
27. [Production Deployment with Docker](#27-production-deployment-with-docker)
28. [Troubleshooting Guide](#28-troubleshooting-guide)
29. [Security Considerations](#29-security-considerations)
30. [Research Limitations & Future Work](#30-research-limitations--future-work)

---

## 1. Project Overview
This repository provides the complete, production-ready, research-grade software platform for the M.Tech Cybersecurity thesis project:
**“A Risk-Based Cybersecurity Awareness Framework Using EDR and SIEM Telemetry with Machine Learning for User Behavior Risk Assessment.”**

The framework bridges enterprise endpoint security monitoring (EDR/SIEM) with human-factor cybersecurity awareness training. By ingesting endpoint telemetry from Wazuh and Sysmon, correlating events into security incidents, evaluating explainable risk through a hybrid mechanism (expert detection rules + Scikit-learn Isolation Forest anomaly detection), and triggering personalized learning interventions with knowledge evaluation quizzes, it provides measurable, risk-adaptive employee training.

---

## 2. Problem Statement
Traditional corporate cybersecurity awareness programs rely on generic, periodic (annual or quarterly) compliance lectures disconnected from daily employee actions. Simultaneously, Security Operations Centers (SOCs) generate high volumes of endpoint telemetry and alerts that remain confined within EDR/SIEM dashboards. Without correlation and automated behavioral risk assessment, organizations fail to identify high-risk user habits and miss opportunities to intervene immediately when risky behaviors occur.

---

## 3. Objectives
1. **Telemetry Ingestion**: Ingest and normalize multi-source endpoint security telemetry (Wazuh, Sysmon, Windows Event Logs).
2. **Multi-Event Correlation**: Correlate related activities (e.g., authentication bursts, malicious URL visits, suspicious process execution) across configurable sliding windows.
3. **Hybrid Risk Assessment**: Combine explainable rule-based scoring ($\alpha = 0.65$) with calibrated unsupervised machine-learning anomaly detection ($\beta = 0.35$).
4. **Targeted Awareness**: Map discrete behavioral risk factors to relevant training modules and automatically assign interventions to employees.
5. **Measurable Outcome Evaluation**: Track quiz pass rates, attempt histories, and subsequent behavioral telemetry to evaluate training effectiveness.

---

## 4. Research Contribution
- **Explainable Hybrid Risk Formulation**: Eliminates black-box ML risk scores by providing auditable, transparent point breakdowns for every security incident.
- **Strict Data Segregation**: Features dedicated, clearly labelled modes for **Live Telemetry** and **Research Simulation Mode**, ensuring experimental synthetic runs are never conflated with live endpoint events.
- **Full Operational Lifecycle**: End-to-end integration from Sysmon/Wazuh alerts to interactive Django Bootstrap 5 SOC dashboards, user training, and server-side quiz grading.

---

## 5. System Architecture

```mermaid
graph TD
    subgraph Monitored_Endpoints["Monitored Endpoints"]
        A1["Windows 10/11 Workstation<br>(Wazuh Agent + Sysmon)"]
        A2["Linux Server<br>(Wazuh Agent + Auditd)"]
        A3["Simulation Scenario Generator<br>(Scenarios 1-7)"]
    end

    subgraph SIEM_Layer["Wazuh SIEM Cluster"]
        B1["Wazuh Manager REST API (:55000)"]
        B2["Wazuh Indexer / OpenSearch (:9200)"]
    end

    subgraph Framework_Core["CyberAware Application (Django 4.2 LTS)"]
        C1["Telemetry Ingestion & Normalizer"]
        C2["Deduplication Engine"]
        C3["Event Correlation Engine (Rules A-G)"]
        C4["Hybrid Risk Engine"]
        C5["ML Engine (Isolation Forest)"]
        C6["Awareness Recommender"]
        C7["Training & Quiz Evaluation"]
    end

    subgraph Database_Layer["Data & Persistence"]
        D1[("PostgreSQL 15 / SQLite3 DB")]
        D2[("Redis 7 Task Broker")]
        D3[("Model Artifacts (.joblib)")]
    end

    subgraph Presentation_Layer["Django Template SOC Dashboards"]
        E1["SOC Executive Dashboard"]
        E2["Analyst Workbench"]
        E3["Awareness Center"]
        E4["Research Analytics"]
    end

    A1 --> B1
    A2 --> B1
    B1 --> B2
    B1 -->|WazuhClient| C1
    A3 -->|Direct Python Ingestion| C1
    C1 --> C2 --> C3 --> C4
    C4 <--> C5
    C5 <--> D3
    C4 --> C6 --> C7
    C1 --> D1
    C3 --> D1
    C4 --> D1
    C7 --> D1
    D1 --> Presentation_Layer
```

---

## 6. Technology Stack
- **Backend**: Python 3.11, Django 4.2 LTS, Django REST Framework
- **Frontend**: Django Templates, HTML5, CSS3, Bootstrap 5.3, Bootstrap Icons, JavaScript
- **Data Visualizations**: Chart.js 4.4
- **Database**: PostgreSQL 15 (with SQLite3 fallback for local dev)
- **Endpoint Monitoring**: Wazuh Agent 4.7+, Microsoft Sysmon v15+
- **SIEM / Search**: Wazuh Manager REST API, Wazuh Indexer (OpenSearch)
- **Machine Learning**: Scikit-Learn 1.6+ (Isolation Forest), Pandas 2.3+, NumPy 2.0+, Joblib
- **Task Processing**: Celery 5.6+, Redis 8.1+
- **Application & Web Servers**: Gunicorn 23.0+, Nginx 1.25+
- **Containerization**: Docker, Docker Compose
- **Testing**: Django Test Runner, Pytest, Pytest-Django

---

## 7. Prerequisites
- Python 3.11 installed
- Git 2.40+ installed
- PostgreSQL 15+ (optional; SQLite3 is active by default for immediate local execution)
- Docker & Docker Compose (optional for containerized deployment)

---

## 8. Local Setup

```bash
# 1. Clone the repository
git clone <repo-url> d:\cyber-security
cd d:\cyber-security

# 2. (Optional) Create virtual environment
python -m venv venv
venv\Scripts\activate   # Windows
# source venv/bin/activate # Linux/macOS

# 3. Install dependencies
pip install -r requirements.txt
```

---

## 9. PostgreSQL Configuration
To connect PostgreSQL, set the following environment variables in `.env`:
```ini
DB_ENGINE=django.db.backends.postgresql
DB_NAME=cyber_awareness_db
DB_USER=postgres
DB_PASSWORD=your_secure_password
DB_HOST=localhost
DB_PORT=5432
```
If `DB_ENGINE` is set to `django.db.backends.sqlite3` (the default), the framework operates cleanly using `db.sqlite3` without external database configuration.

---

## 10. Environment Variables
Create a `.env` file based on `.env.example`:
```ini
DEBUG=True
SECRET_KEY=your-secure-django-secret-key
ALLOWED_HOSTS=*

DB_ENGINE=django.db.backends.sqlite3
DB_NAME=db.sqlite3

CELERY_BROKER_URL=redis://localhost:6379/0
CELERY_RESULT_BACKEND=redis://localhost:6379/0
CELERY_TASK_ALWAYS_EAGER=True

WAZUH_API_URL=https://127.0.0.1:55000
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=your_wazuh_password
WAZUH_VERIFY_SSL=False
WAZUH_INDEXER_URL=https://127.0.0.1:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASSWORD=your_indexer_password
```

---

## 11. Database Migrations

```bash
# Verify system configuration
python manage.py check

# Generate app migrations
python manage.py makemigrations

# Apply migrations
python manage.py migrate
```

---

## 12. Superuser and User Roles Creation
Run the automated initialization script to seed roles, departments, workstations, and default accounts:
```bash
python scripts/seed_demo_data.py
```
This script provisions:
- **`admin`** (`SUPER_ADMIN`): `AdminPassword123!`
- **`sec_admin`** (`SECURITY_ADMIN`): `SecAdminPassword123!`
- **`sec_analyst`** (`SECURITY_ANALYST`): `AnalystPassword123!`
- **`alice`** (`NORMAL_USER`): `UserPassword123!`
- **`bob`** (`NORMAL_USER`): `UserPassword123!`

---

## 13. Starting Django

```bash
python manage.py runserver 127.0.0.1:8000
```
Open your browser at `http://127.0.0.1:8000/`.

---

## 14. Starting Celery and Redis
For asynchronous worker processing:
```bash
# Terminal 1: Celery Worker
celery -A config worker --loglevel=info --concurrency=2

# Terminal 2: Celery Beat
celery -A config beat --loglevel=info
```
*(In local dev mode, `CELERY_TASK_ALWAYS_EAGER=True` executes tasks in-process without Redis).*

---

## 15. Wazuh Integration Setup
1. Log into CyberAware as `sec_admin` or `admin`.
2. Navigate to **SIEM / Wazuh** (`/integrations/`).
3. Click **Add Integration Source** or edit **Primary Wazuh Manager Cluster**.
4. Enter your Wazuh API URL (`https://<wazuh-ip>:55000`), credentials reference, and click **Save**.
5. Click **Test Connectivity**. The system performs a live handshake with `/security/user/authenticate` and `/manager/info`, reporting cluster status and compilation version.

---

## 16. Sysmon Configuration Prerequisites
To monitor Windows workstations:
1. Download Microsoft Sysmon from Microsoft Sysinternals.
2. Install with SwiftOnSecurity or Florian Roth configuration:
   ```cmd
   sysmon.exe -accepteula -i sysmonconfig.xml
   ```
3. In `ossec.conf` on the Wazuh Agent, include channel:
   ```xml
   <localfile>
     <location>Microsoft-Windows-Sysmon/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```

---

## 17. SIEM Permissions & Least Privilege
- Wazuh integration queries use read-only accounts assigned to the `wazuh-wui` or custom `soc_telemetry_reader` security group.
- Write or configuration-modification APIs are never queried.
- Raw query parameters are strictly validated; arbitrary OpenSearch queries from users are prohibited.

---

## 18. Event Normalization Pipeline
Implemented in `telemetry/services/normalizer.py`:
- Converts native Wazuh alerts and Sysmon JSON into standardized `SecurityEvent` fields:
  - Timezone-aware timestamp
  - Canonical event types (`AUTH_FAILURE`, `AUTH_SUCCESS`, `URL_ACCESS`, `PROCESS_CREATION`, `FILE_CREATION`)
  - Normalized severity levels (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
  - Identity attribution (Sysmon logon targetUserName parsed without domain prefix)
  - Evidence level tags (`DNS_LOOKUP_OBSERVED`, `URL_ACCESS_CONFIRMED`, `URL_REPUTATION_MATCH`)
- Unknown events are stored as `UNKNOWN` rather than discarded.
- Database deduplication on `(source_type, source_event_id)` prevents duplicate event ingestion.

---

## 19. Correlation Rules (Rules A through G)
Implemented in `correlation/services/engine.py`:
- **Rule A (`RULE_A_FAILED_AUTH`)**: 5+ failed logins within 5 minutes.
- **Rule B (`RULE_B_SUCCESS_AFTER_FAILURES`)**: Successful authentication following 3+ failures within 10 minutes.
- **Rule C (`RULE_C_AUTH_PLUS_WEB`)**: Authentication anomaly + visit to flagged URL within 15 minutes.
- **Rule D (`RULE_D_PROCESS_AFTER_DOWNLOAD`)**: File creation/download followed by process execution within 15 minutes.
- **Rule E (`RULE_E_MULTIPLE_ENDPOINT_ALERTS`)**: 4+ distinct alerts on a host within 30 minutes.
- **Rule F (`RULE_F_UNUSUAL_LOGIN_CONTEXT`)**: Off-hours authentication (00:00 to 05:00 UTC).
- **Rule G (`RULE_G_REPEATED_RISKY_BEHAVIOR`)**: User involved in $\ge 2$ incidents over rolling 7 days.

---

## 20. Risk-Scoring Methodology & Hybrid Formula

The system computes an explainable, bounded risk score $[0, 100]$:

$$
\text{Risk}_{\text{hybrid}} = 0.65 \cdot \text{Score}_{\text{rule}} + 0.35 \cdot \text{Score}_{\text{ML}}
$$

- If ML model is offline, falls back transparently to $\text{Score}_{\text{rule}}$ (`RULE_ONLY`).
- Attributed factors are stored in `RiskFactor` records with explicit point contributions (+10, +15, +20, +30).
- Decision text is recorded with transparent rationale for SOC analysts.

---

## 21. ML Feature Engineering (12-Dimensional Schema)
Calculated by `ml_engine/services/feature_extractor.py`:
1. `failed_login_count`
2. `successful_login_count`
3. `ratio_failed_to_successful`
4. `auth_failures_5min`
5. `off_hours_login_indicator`
6. `unique_endpoints_used`
7. `network_connection_count`
8. `dns_or_url_alert_count`
9. `suspicious_process_count`
10. `suspicious_file_count`
11. `edr_alert_count`
12. `distinct_event_categories`

---

## 22. ML Training and Evaluation Commands

```bash
# 1. Train and activate Isolation Forest
python manage.py train_anomaly_model --version 1.0.0 --contamination 0.05 --estimators 150 --seed 42

# 2. View model metrics & confusion matrix
python manage.py evaluate_anomaly_model

# 3. View model inventory and artifact status
python manage.py show_model_status
```

---

## 23. Awareness Recommendation Mapping
Implemented in `awareness/services/recommender.py`:
- Incident risk factors dynamically map to educational curriculum modules:
  - Credential stress $\rightarrow$ **Credential Hygiene, Brute-Force Defense, & MFA Fatigue**
  - Malicious URL queries $\rightarrow$ **Recognizing Modern Spear-Phishing & Deceptive URLs**
  - Download & process anomalies $\rightarrow$ **Safe File Handling & Preventing Unauthorized Process Execution**
- Module assignments are created with due dates and tracked until the user passes the knowledge assessment quiz.

---

## 24. Research Simulation Commands (Scenarios 1 through 7)
Generate controlled research test scenarios:
```bash
# Execute specific scenario
python manage.py generate_scenario --scenario normal
python manage.py generate_scenario --scenario repeated_login_failures
python manage.py generate_scenario --scenario suspicious_url
python manage.py generate_scenario --scenario download_and_process
python manage.py generate_scenario --scenario unusual_login_context
python manage.py generate_scenario --scenario combined_sequence
python manage.py generate_scenario --scenario benign_anomaly

# Execute complete experimental test suite (all 7 scenarios)
python manage.py generate_scenario --scenario all

# Clean up ONLY simulated data (never touches live telemetry)
python manage.py cleanup_simulation --force
```

---

## 25. Dashboard Usage & SOC Views
- **Executive SOC Dashboard** (`/analytics/admin-dashboard/`): High-level operational posture, reporting host freshness, incident severities, and awareness completion rates.
- **Analyst SOC Workbench** (`/analytics/analyst-dashboard/`): Priority triage queue, correlated evidence timelines, and high-risk entity watchlists.
- **Incident Detail View** (`/incidents/<id>/`): Multi-event timeline, attributed factors, ML anomaly contribution, and analyst resolution forms.
- **Awareness Center** (`/awareness/`): End-user view of assigned modules, learning objectives, and interactive quizzes.
- **Research Analytics** (`/analytics/research/`): Empirical comparison of Rule-Only vs. ML-Only vs. Hybrid paradigms.

---

## 26. Automated Testing
Run the complete test suite:
```bash
# Django Test Runner
python manage.py test tests/

# Pytest Runner
python -m pytest -q
```
*Current test suite status: 14/14 automated tests passing.*

---

## 27. Production Deployment with Docker

```bash
# 1. Build and run all containers
docker-compose up -d --build

# 2. Run migrations in container
docker-compose exec web python manage.py migrate

# 3. Seed curriculum and users
docker-compose exec web python scripts/seed_demo_data.py

# 4. Access application at http://localhost
```

---

## 28. Troubleshooting Guide
- **Wazuh Connection Refused**: Verify Wazuh Manager port 55000 is open in firewall; check `WAZUH_VERIFY_SSL=False` if using self-signed TLS certificates.
- **No Active ML Model**: Run `python manage.py train_anomaly_model` to generate an active model artifact.
- **Celery Tasks Pending**: Ensure Redis is running on port 6379, or set `CELERY_TASK_ALWAYS_EAGER=True` in `.env`.

---

## 29. Security Considerations
- Role-based authorization enforced strictly in backend decorators and services.
- Correct quiz answers are never transmitted to client browsers before submission.
- Integration credentials and API tokens are never saved in plaintext database fields or logs.
- CSRF protection, SQL injection parameterization, and output escaping enabled across all views.

---

## 30. Research Limitations & Future Work
- Isolation Forest identifies statistical outliers relative to baseline training data, not absolute threat truth.
- Endpoint telemetry alone does not capture TLS-encrypted URL paths without proxy assistance.
- Future work includes incorporating graph neural networks (GNN) for lateral movement correlation and evaluating long-term knowledge retention decay.

