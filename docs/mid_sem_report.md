# A RISK-BASED CYBERSECURITY AWARENESS FRAMEWORK USING EDR AND SIEM TELEMETRY WITH MACHINE LEARNING FOR USER BEHAVIOR RISK ASSESSMENT

**BITS ZG628T: Dissertation (Mid-Semester Progress Report)**

by

**(Insert Student Name)**  
**(Insert Student ID Number)**

Dissertation work carried out at  
**(Insert Organization Name, Location Name)**

Submitted in partial fulfilment of **M.Tech. (Cybersecurity / Software Systems)**  
degree programme

Under the Supervision of  
**(Insert Supervisor Name)**  
**(Insert Organization Name, Location Name)**

**BIRLA INSTITUTE OF TECHNOLOGY & SCIENCE**  
**PILANI (RAJASTHAN)**  
**November 2026**

---

## ABSTRACT

Cybersecurity threats such as credential stuffing, spear-phishing, unauthorized access, and malicious downloads pose severe risks to enterprise endpoints. Although Endpoint Detection and Response (EDR) and Security Information and Event Management (SIEM) tools capture security events, isolated alerts often fail to convey the overall behavioral risk of a user's action sequence, while conventional cybersecurity awareness programs remain static, periodic, and disconnected from real user behavior.

This dissertation presents the design and implementation of a **Risk-Based Cybersecurity Awareness Framework Using EDR and SIEM Telemetry with Machine Learning for User Behavior Risk Assessment**. Built using **Python, Django, PostgreSQL, Scikit-learn, Sysmon, and Wazuh**, the system ingests endpoint security telemetry, normalizes and deduplicates events into a unified schema, and correlates multi-stage attack sequences across configurable sliding time windows (Rules A–G).

To address both deterministic threat indicators and subtle behavioral deviations, the framework implements a **hybrid risk assessment model** combining rule-based factor attribution ($\alpha = 0.65$) with an unsupervised **Isolation Forest** anomaly detection model ($\beta = 0.35$) trained on a 12-dimensional behavioral feature schema (`v1_12features`). Each risk assessment generates an explainable risk score ($0\text{--}100$) with itemized contributing factors and automatically maps detected risk patterns to personalized cybersecurity awareness modules and server-graded quizzes.

To support resource-constrained development alongside enterprise deployment, the architecture introduces a **dual-mode telemetry adapter layer** supporting lightweight real-time collection via **Microsoft Sysmon and Windows Security Logs (Mode A)** as well as **Wazuh Manager REST API integration (Mode B)**. At the mid-semester milestone, the core backend, hybrid risk engine, ML pipeline, Sysmon collector, and role-based SOC dashboards have been implemented and verified with **20 automated tests** and a **7-scenario research simulation suite**.

**Signature of the Student** ______________________ &nbsp;&nbsp;&nbsp;&nbsp; **Signature of the Supervisor** ______________________  
Name: &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Name:  
Date: &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Date:  
Place: &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Place:

---

## CONTENTS

1. MODULES IN THE CYBERSECURITY AWARENESS FRAMEWORK ................................................................. 4
2. PROJECT METHODOLOGY & FUNCTIONAL BLOCK DIAGRAM ................................................................ 6
3. MAJOR TECHNICAL SPECIFICATIONS & IMPLEMENTATION DETAILS ...................................................... 9
4. DESIGN CONSIDERATIONS & PROBLEM-SOLVING APPROACH ............................................................. 11
5. MID-SEMESTER PROGRESS, PARTIAL DEMO SCOPE & FUTURE PLAN ................................................... 12
6. ABBREVIATIONS ...................................................................................................................................... 14
7. REFERENCES ........................................................................................................................................... 15

### List of Figures
- **Figure 1**: Modular Architecture of the CyberAware Framework ................................................................... 4
- **Figure 2**: End-to-End Event Processing & Hybrid Risk Assessment Methodology ....................................... 6

### List of Tables
- **Table 1**: Technical Specifications of the Implemented Framework ............................................................... 9
- **Table 2**: Correlation Rules Implemented (Rules A through G) .................................................................... 10
- **Table 3**: Project Execution Plan & Mid-Semester Status ............................................................................. 12
- **Table 4**: List of Abbreviations ..................................................................................................................... 14

---

## 1. MODULES IN THE CYBERSECURITY AWARENESS FRAMEWORK

The system is architected as a modular **Django 4.2** application backed by **PostgreSQL** (with SQLite fallback for local development), **Celery/Redis**, and **Scikit-learn**. The primary functional modules are illustrated in Figure 1 and described below:

```mermaid
flowchart LR
    T["1. Telemetry & Adapters<br>(Sysmon / Wazuh)"] --> C["2. Correlation Engine<br>(Rules A - G)"]
    C --> I["3. Incident Management<br>(Evidence & Timeline)"]
    I --> M["4. ML Anomaly Engine<br>(Isolation Forest)"]
    I --> R["5. Hybrid Risk Engine<br>(Explainable Scoring)"]
    M --> R
    R --> A["6. Awareness Engine<br>(Targeted Mapping)"]
    A --> Q["7. Training & Quizzes<br>(Server-Side Grading)"]
    Q --> D["8. SOC & Research<br>Dashboards"]
```
*Figure 1: Modular Architecture of the CyberAware Framework*

### System / Sub-System Description

The framework consists of the following implemented Django applications and service layers:

**(a) Accounts & Role-Based Access Control (`accounts`)**  
Manages user authentication, organizational departments, and four backend-enforced security roles: `SUPER_ADMIN`, `SECURITY_ADMIN`, `SECURITY_ANALYST`, and `NORMAL_USER`. Access control is enforced at the view and API layers rather than relying solely on UI visibility.

**(b) Endpoint Inventory (`endpoints`)**  
Maintains monitored endpoint records (`Endpoint` model) including hostname, Wazuh/Sysmon agent identifier, operating system, IP address, explicit user assignment, and reporting freshness status (30-minute active heartbeat threshold).

**(c) SIEM & EDR Integration (`integrations`)**  
Provides the `WazuhClient` service (`integrations/services/wazuh_client.py`) supporting JWT-authenticated communication with Wazuh Manager REST API (`:55000`) and Wazuh Indexer (`:9200`), connection health verification, and environment-referenced credential management.

**(d) Telemetry Ingestion, Normalization & Adapter Layer (`telemetry`)**  
Implements a pluggable Source Adapter Layer (`SysmonAdapter`, `WazuhAdapter`, `TelemetryAdapterFactory`) and `EventNormalizer` that convert heterogeneous logs into the unified `SecurityEvent` schema. Enforces database-level deduplication (`UniqueConstraint` on `source_type` and `source_event_id`) and strict separation between live telemetry (`is_simulated=False`) and synthetic research data (`is_simulated=True`). Also exposes an authenticated REST ingestion endpoint (`/telemetry/api/ingest/`) for the lightweight Windows Sysmon collector (`scripts/sysmon_collector.py`).

**(e) Event Correlation Engine (`correlation`)**  
Implements a deterministic, sliding time-window correlation engine (`CorrelationEngine`) evaluating seven configurable multi-event rules (Rules A through G) across 5-to-30-minute windows and rolling 7-day histories without generating duplicate incident tickets.

**(f) Incident Management (`incidents`)**  
Manages `SecurityIncident` lifecycle states (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`), analyst assignment, investigation notes, and chronological `IncidentEvent` evidence timelines recording each event's functional role in an attack sequence.

**(g) Hybrid Risk Engine (`risk_engine`)**  
Computes explainable risk scores ($0\text{--}100$) by aggregating discrete rule-based `RiskFactor` contributions with calibrated Machine Learning anomaly scores. Persists historical `RiskAssessment` records categorized into `LOW` ($0\text{--}24$), `MEDIUM` ($25\text{--}49$), `HIGH` ($50\text{--}74$), and `CRITICAL` ($75\text{--}100$) bands, and provides a transparent `RULE_ONLY` fallback when no ML model is active.

**(h) Machine Learning Pipeline (`ml_engine`)**  
Extracts a standardized 12-dimensional numerical behavioral feature vector (`FeatureExtractor`), trains and versions Scikit-learn `IsolationForest` models (`MLTrainingPipeline`), persists `.joblib` model artifacts outside public directories, and executes real-time calibrated inference (`MLInferenceService`).

**(i) Cybersecurity Awareness & Recommendation Engine (`awareness`)**  
Maps detected behavioral risk factors (e.g., `FAILED_AUTH_SEQUENCE`, `MALICIOUS_URL_CONFIRMED`, `SUSPICIOUS_FILE_DOWNLOAD`) to structured educational modules (`AwarenessContent`) and automatically creates `AwarenessAssignment` records. Also supports **proactive training assignment** (`/awareness/assign/`) so administrators can send preventive training before a user reaches high risk.

**(j) Training, Quizzes & Audit (`training`, `analytics`, `audit`)**  
Delivers multiple-choice knowledge assessments with strict server-side grading (correct answers are never exposed to the browser prior to submission), tracks completion rates, renders Chart.js SOC and Research Analytics dashboards, exports sanitized CSV reports, and records administrative actions in `AuditLog`.

---

## 2. PROJECT METHODOLOGY & FUNCTIONAL BLOCK DIAGRAM

To address the mid-semester requirement for a clearly defined **project methodology**, the framework follows a structured **7-Stage Closed-Loop Behavioral Risk & Awareness Methodology** (Figure 2):

```mermaid
flowchart TD
    S1["Stage 1: Dual-Mode Telemetry Collection<br>Mode A: Sysmon + Win Security -> Python Collector<br>Mode B: Wazuh Agent -> Wazuh Manager API"] --> S2
    S2["Stage 2: Source Adaptation & Normalization<br>Common Schema + SHA-256 / UniqueConstraint Deduplication"] --> S3
    S3["Stage 3: Sliding-Window Event Correlation<br>Evaluate Rules A-G across 5-30 min windows -> SecurityIncident"] --> S4
    S4["Stage 4: Behavioral Feature Engineering<br>Extract 12-dim Feature Vector (v1_12features)"] --> S5
    S5["Stage 5: Unsupervised ML Anomaly Detection<br>Isolation Forest d(x) -> Calibrated Score [0, 100]"] --> S6
    S3 --> S6
    S6["Stage 6: Explainable Hybrid Risk Calculation<br>Risk = 0.65(Rule Score) + 0.35(ML Score) + RiskFactors"] --> S7
    S7["Stage 7: Targeted Awareness & Outcome Evaluation<br>Auto-Assign Module -> Server-Graded Quiz (>=70%) -> Dashboard"]
```
*Figure 2: End-to-End Event Processing & Hybrid Risk Assessment Methodology*

### Detailed Methodology Steps

1. **Stage 1 — Telemetry Acquisition (Dual-Mode Strategy)**:  
   To overcome hardware constraints on standard development laptops where running the full Wazuh/OpenSearch Docker stack is resource-prohibitive, the system implements **Mode A (Lightweight Sysmon Collector)** alongside **Mode B (Full Wazuh SIEM)**:
   - *Mode A*: Microsoft Sysmon (`Sysmon64.exe` with `sysmonconfig.xml`) captures Process Creation (Event ID 1), Network Connections (ID 3), File Creation (ID 11), and DNS Queries (ID 22). A lightweight Python collector (`scripts/sysmon_collector.py`) reads `Microsoft-Windows-Sysmon/Operational` and Windows `Security` logs (`4624`, `4625`) via `pywin32` (`EvtQuery`) and ships batches to `/telemetry/api/ingest/` authenticated with `X-Telemetry-Token`.
   - *Mode B*: Wazuh Agents forward logs to Wazuh Manager, and `WazuhClient` polls `/alerts` via JWT-authenticated REST requests.

2. **Stage 2 — Normalization & Deduplication**:  
   `TelemetryAdapterFactory` normalizes events from both modes into a single schema (`SecurityEvent`). Domain prefixes (e.g., `CORP\student` $\rightarrow$ `student`) are stripped without inferring user identity solely from IP addresses. Evidence fidelity is preserved (`DNS_LOOKUP_OBSERVED` vs. `URL_ACCESS_CONFIRMED`). Duplicate events are rejected at the database layer via `UniqueConstraint(fields=['source_type', 'source_event_id'])`.

3. **Stage 3 — Temporal Multi-Event Correlation**:  
   `CorrelationEngine` groups events by user and endpoint across sliding time windows. If an open incident already exists for the same rule and entity, new evidence is appended via `IncidentEvent` rather than creating duplicate incidents.

4. **Stage 4 — Behavioral Feature Engineering (`v1_12features`)**:  
   `FeatureExtractor` computes 12 numerical features from incident event windows: `failed_login_count`, `successful_login_count`, `ratio_failed_to_successful`, `auth_failures_5min`, `off_hours_login_indicator`, `unique_endpoints_used`, `network_connection_count`, `dns_or_url_alert_count`, `suspicious_process_count`, `suspicious_file_count`, `edr_alert_count`, and `distinct_event_categories`.

5. **Stage 5 — Unsupervised Anomaly Detection (Isolation Forest)**:  
   Scikit-learn's `IsolationForest` ($n_{\text{estimators}}=150$, $\text{contamination}=0.05$, $\text{random\_state}=42$) computes a continuous decision function $d(x)$, where negative values denote behavioral outliers. The raw score is calibrated into a bounded $[0, 100]$ anomaly score:
   $$S_{\text{ML}} = \text{clip}\big(50.0 - (d(x) \times 250.0),\ 0.0,\ 100.0\big)$$

6. **Stage 6 — Explainable Hybrid Risk Scoring**:  
   Rule-based `RiskFactor` weights (e.g., Failed Auth Burst $+10\text{--}25$, Success After Failures $+15$, Malicious URL $+30$, Suspicious Download $+15$, Suspicious Process $+20$) are summed and bounded to $[0, 100]$ to form $S_{\text{rule}}$. The hybrid risk score is computed as:
   $$\text{Risk}_{\text{hybrid}} = \alpha \cdot S_{\text{rule}} + \beta \cdot S_{\text{ML}} \quad (\alpha = 0.65,\ \beta = 0.35)$$
   If no ML model is active, the engine falls back transparently to `RULE_ONLY` ($\text{Risk} = S_{\text{rule}}$).

7. **Stage 7 — Contextual Awareness Intervention & Evaluation**:  
   `AwarenessRecommenderService` maps `RiskFactor` codes to curriculum categories (`authentication-security`, `mfa`, `phishing-social-engineering`, `safe-browsing`, `malware-prevention`). Users review modules and complete server-graded multiple-choice quizzes ($\ge 70\%$ passing threshold), updating completion metrics on the SOC Admin and Research Analytics dashboards.

---

## 3. MAJOR TECHNICAL SPECIFICATIONS & IMPLEMENTATION DETAILS

| SL No | Technical Parameter | Implementation Specification |
|:---:|:---|:---|
| 1. | **Backend Framework** | Python 3.11.0, Django 4.2.23, Django REST Framework 3.15.2 |
| 2. | **Frontend & Visualization** | Django Templates, HTML5, CSS3 (Custom Dark SOC Theme), Bootstrap 5.3, Chart.js 4.4 |
| 3. | **Database Layer** | PostgreSQL 15 (Production via `psycopg2-binary`) with SQLite3 local dev fallback |
| 4. | **Endpoint Telemetry (Mode A)** | Microsoft Sysmon (`Sysmon64.exe` + `sysmonconfig.xml`), Windows Security Logs, `pywin32` collector |
| 5. | **SIEM / EDR (Mode B)** | Wazuh Manager REST API (`:55000`), Wazuh Indexer / OpenSearch (`:9200`), `WazuhClient` |
| 6. | **Machine Learning Stack** | Scikit-learn 1.6.1 (`IsolationForest`), Pandas 2.3.1, NumPy 2.0.2, Joblib 1.4.2 |
| 7. | **Asynchronous Processing** | Celery 5.6.3 & Redis 8.1.0 (with `CELERY_TASK_ALWAYS_EAGER=True` dev fallback) |
| 8. | **API Security & Auth** | `hmac.compare_digest` token auth (`X-Telemetry-Token`), RBAC decorators, CSRF protection |
| 9. | **Containerization & Serving** | Docker, Docker Compose, Gunicorn 23.0.0, Nginx 1.25 |
| 10. | **Testing Framework** | Pytest 9.2.0, `pytest-django` 4.14.0, Django `TestCase` (**20 automated tests passing**) |
| 11. | **ML Training Split & Seed** | 80% Train (480 vectors) / 20% Test (120 vectors), `random_seed=42` |
| 12. | **Risk Band Thresholds** | Low: `0–24`, Medium: `25–49`, High: `50–74`, Critical: `75–100` |

*Table 1: Technical Specifications of the Implemented Framework*

### Implemented Correlation Rules (Rules A through G)

| Rule ID | Rule Name | Detection Condition & Sliding Window | Severity | Target Awareness |
|:---|:---|:---|:---:|:---|
| `RULE_A_FAILED_AUTH` | Repeated Auth Failures | $\ge 5$ failed logins within 5 minutes for same user/host | `MEDIUM` | Authentication & MFA |
| `RULE_B_SUCCESS_AFTER_FAILURES` | Success After Failures | Successful login within 10 mins after $\ge 3$ failures | `MEDIUM` | Credential Hygiene |
| `RULE_C_AUTH_PLUS_WEB` | Auth Anomaly + Web | Auth anomaly + flagged/malicious URL within 15 mins | `HIGH` | Phishing & Safe Browsing |
| `RULE_D_PROCESS_AFTER_DOWNLOAD` | Process After Download | File download/creation followed by process spawn ($\le 15$m) | `HIGH` | Malware Prevention |
| `RULE_E_MULTIPLE_ENDPOINT_ALERTS` | Endpoint Alert Cluster | $\ge 4$ security alerts on a single host within 30 mins | `HIGH` | General Security & EDR |
| `RULE_F_UNUSUAL_LOGIN_CONTEXT` | Off-Hours Login Context | Successful authentication between 00:00 and 05:00 UTC | `LOW` | Identity Verification |
| `RULE_G_REPEATED_RISKY_BEHAVIOR` | Chronic Risky Behavior | User triggers $\ge 2$ incidents over rolling 7-day period | `HIGH` | Data Protection & Policy |

*Table 2: Correlation Rules Implemented (Rules A through G)*

---

## 4. DESIGN CONSIDERATIONS & PROBLEM-SOLVING APPROACH

During implementation, several practical engineering and research problems were identified and solved:

1. **Solving Hardware Resource Constraints (Dual-Mode Telemetry)**:  
   Running a full Wazuh Manager + OpenSearch Indexer stack alongside Django and PostgreSQL requires 8+ GB RAM. To enable real endpoint monitoring on a standard laptop without redesigning the core pipeline, a **Source Adapter Layer** (`SysmonAdapter` and `WazuhAdapter`) was engineered so live Windows Sysmon and Security logs feed directly into the exact same normalization, correlation, ML, and risk engines.

2. **Preventing Telemetry False Positives & Identity Misattribution**:  
   - *URL Visibility Accuracy*: Because Sysmon Event ID 22 observes DNS queries rather than decrypted HTTPS paths, the normalizer explicitly distinguishes `DNS_LOOKUP_OBSERVED` from proxy-verified `URL_ACCESS_CONFIRMED`.
   - *No IP-Only Attribution*: User identity is never inferred solely from IP addresses (which fail under NAT/DHCP/shared hosts); attribution uses authenticated OS logon fields (`targetUserName`).

3. **Eliminating Client-Side Quiz Leakage & Duplicate Incident Spam**:  
   - Quiz `AnswerOption.is_correct` flags are never serialized to the browser; evaluation happens strictly on the server upon `POST`.
   - `CorrelationEngine._get_or_create_incident` consolidates incoming related alerts into existing `OPEN`/`INVESTIGATING` incidents, while `AwarenessRecommenderService` avoids re-assigning active modules.

4. **Proactive Risk Prevention & UI Contrast Hardening**:  
   - Added a **User Risk Watchlist** on the SOC Admin Dashboard and a **Proactive Awareness Assignment** workflow (`/awareness/assign/`) so administrators can send preventive training *before* a user becomes high-risk, plus an **Enterprise Training & Completion Tracker** (`/awareness/?view=all`).
   - Resolved Bootstrap 5.3 dark-mode CSS variable overrides in `static/css/soc.css` (`--bs-table-color`, `.text-muted`, `.form-control`) to guarantee high-contrast readability across all SOC views.

---

## 5. MID-SEMESTER PROGRESS, PARTIAL DEMO SCOPE & FUTURE PLAN

### Mid-Semester Partial Demo Scope (Ready for Viva Demonstration)
For the mid-semester viva, the following live working prototype is demonstrated:
1. **Live Sysmon Ingestion (Mode A)**: Real-time Windows Sysmon events captured by `scripts/sysmon_collector.py` on the local machine, ingested via `/telemetry/api/ingest/`, and displayed in `/telemetry/?mode=live` and `/endpoints/`.
2. **Multi-Stage Attack Correlation (Simulation Scenario 6)**: Deterministic execution of `python manage.py generate_scenario --scenario combined_sequence --user alice` demonstrating 5 failed logins $\rightarrow$ 1 success $\rightarrow$ malicious `example.test` URL $\rightarrow$ file download $\rightarrow$ `cmd.exe` process execution.
3. **Explainable Hybrid Risk & ML Inference**: Live calculation combining Rule Factors with the active `IsolationForest` (`v1.0.0`) model, inspectable in `/incidents/<id>/` and `/ml/`.
4. **End-User Awareness & Quiz Remediation**: Logging in as `alice`, completing the assigned module and server-graded quiz, and verifying real-time completion tracking on `/awareness/?view=all` and `/analytics/admin-dashboard/`.
5. **Automated Test Verification**: Running `python -m pytest -q` (**20/20 tests passing**).

### Project Execution Plan

| Sl No | Phases | Start Date – End Date | Work to be Done | Status |
|:---:|:---|:---|:---|:---:|
| 1 | Dissertation outline | Week 1 | Literature review and prepare Dissertation outline | **COMPLETED** |
| 2 | Design and Development | Week 2 – Week 5 | Design & Development Activity (Django, Telemetry Adapters, Correlation, ML & Risk Engine, Awareness UI) | **COMPLETED** |
| 3 | Testing | Week 6 – Week 7 | Software Testing, User Evaluation and Conclusion | **PENDING** |
| 4 | Dissertation Review | Week 7 – Week 8 | Submit dissertation to supervisor & Additional Examiner for review and feedback | **PENDING** |
| 5 | Submission | Week 8 | Final Review and submission of dissertation | **PENDING** |

*Table 3: Project Execution Plan & Mid-Semester Status*

---

## 6. ABBREVIATIONS

| Abbreviation | Full Form |
|:---|:---|
| API | Application Programming Interface |
| CSV | Comma-Separated Values |
| DNS | Domain Name System |
| EDR | Endpoint Detection and Response |
| F1 | F1-Score (Harmonic Mean of Precision and Recall) |
| FPR | False Positive Rate |
| HTTP / HTTPS | Hypertext Transfer Protocol / Secure |
| JWT | JSON Web Token |
| ML | Machine Learning |
| MFA | Multi-Factor Authentication |
| ORM | Object-Relational Mapping |
| RBAC | Role-Based Access Control |
| REST | Representational State Transfer |
| SIEM | Security Information and Event Management |
| SOC | Security Operations Center |
| Sysmon | System Monitor (Microsoft Sysinternals) |
| TTP | Tactics, Techniques, and Procedures |
| UI | User Interface |

*Table 4: List of Abbreviations*

---

## 7. REFERENCES

[1] Wazuh, “Wazuh Documentation: Components & REST API.” Available: https://documentation.wazuh.com/current/getting-started/components/index.html  
[2] F. T. Liu, K. M. Ting, and Z.-H. Zhou, “Isolation Forest,” in *Proceedings of the Eighth IEEE International Conference on Data Mining (ICDM)*, 2008, pp. 413–422. DOI: https://doi.org/10.1109/ICDM.2008.17  
[3] M. Merritt et al., *Building a Cybersecurity and Privacy Learning Program*, NIST Special Publication 800-50 Revision 1, National Institute of Standards and Technology, September 2024. DOI: https://doi.org/10.6028/NIST.SP.800-50r1  
[4] National Institute of Standards and Technology, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29, February 2024. DOI: https://doi.org/10.6028/NIST.CSWP.29  
[5] MITRE, “MITRE ATT&CK: Adversarial Tactics, Techniques, and Common Knowledge.” Available: https://attack.mitre.org/  
[6] Microsoft Sysinternals, “Sysmon v15+ Documentation.” Available: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon  
[7] R. Sommer and V. Paxson, “Outside the Closed World: On Using Machine Learning for Network Intrusion Detection,” in *2010 IEEE Symposium on Security and Privacy*, 2010, pp. 305–316. DOI: https://doi.org/10.1109/SP.2010.25  

