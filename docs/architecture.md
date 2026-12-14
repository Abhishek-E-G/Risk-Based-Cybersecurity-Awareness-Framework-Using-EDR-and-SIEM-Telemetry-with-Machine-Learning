# System Architecture & Event Flow

## 1. High-Level System Architecture

The CyberAware Framework ingests heterogeneous security events from monitored Windows and Linux endpoints via Wazuh Agents and Sysmon, correlates multi-event sequences across configurable time windows, evaluates risk through a hybrid mechanism (deterministic rule weights + Isolation Forest anomaly detection), and provides targeted cybersecurity awareness interventions with knowledge evaluation quizzes.

```mermaid
graph TD
    subgraph Monitored_Endpoints["Monitored Endpoints"]
        A1["Windows 10/11 Workstation<br>(Wazuh Agent + Sysmon)"]
        A2["Linux Server<br>(Wazuh Agent + Auditd)"]
        A3["Simulation Scenario Generator<br>(Scenarios 1-7)"]
    end

    subgraph EDR_SIEM_Infrastructure["EDR & SIEM Infrastructure"]
        B1["Wazuh Manager<br>(REST API :55000)"]
        B2["Wazuh Indexer / OpenSearch<br>(Security Alerts Index)"]
    end

    subgraph Framework_Core["CyberAware Framework Core (Django & Celery)"]
        C1["Telemetry Ingestion & Normalizer<br>(EventNormalizer Service)"]
        C2["Deduplication Engine<br>(Unique Source Constraint)"]
        C3["Event Correlation Engine<br>(Rules A through G)"]
        C4["Hybrid Risk Engine<br>(Rule Scoring + ML Outlier)"]
        C5["ML Engine<br>(Isolation Forest v1.0.0)"]
        C6["Awareness Recommender<br>(Category Mapping & Assignment)"]
        C7["Training & Quiz Engine<br>(Server-Side Grading)"]
    end

    subgraph Data_Storage["Persistent Storage"]
        D1[("PostgreSQL Database<br>Normalized Events & Assessments")]
        D2[("Redis Broker & Cache")]
        D3[("Model Artifacts Repository<br>.joblib persistence")]
    end

    subgraph Presentation_Layer["Presentation Layer (Django Templates & Chart.js)"]
        E1["SOC Executive Dashboard"]
        E2["Security Analyst Workbench"]
        E3["User Awareness Center"]
        E4["Academic Research Evaluation"]
    end

    A1 --> B1
    A2 --> B1
    B1 --> B2
    B1 -->|WazuhClient REST API| C1
    A3 -->|Direct Python Ingestion| C1

    C1 --> C2
    C2 --> D1
    C2 --> C3
    C3 --> C4
    C4 <--> C5
    C5 <--> D3
    C4 --> D1
    C4 --> C6
    C6 --> C7
    C7 --> D1
    D1 --> Presentation_Layer
```

---

## 2. Event-Processing Sequence Diagram

The following sequence illustrates the complete lifecycle of a credential attack followed by a malicious URL download and process execution:

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as Threat Actor / User
    participant EP as Monitored Endpoint (Sysmon)
    participant WM as Wazuh SIEM
    participant ING as Telemetry Normalizer
    participant CORR as Correlation Engine
    participant ML as ML Inference Service
    participant RISK as Hybrid Risk Engine
    participant AWARE as Awareness Recommender
    actor Analyst as Security Analyst
    actor User as Monitored Employee

    Attacker->>EP: Failed logons (x5 in 2m) -> Successful login -> Flagged URL
    EP->>WM: Sysmon Events 4625, 4624, 22 (DNS query)
    WM->>ING: Ingest Alert JSON Payload
    ING->>ING: Normalize to SecurityEvent Schema & Deduplicate
    ING->>CORR: Trigger Sliding Window Evaluation
    CORR->>CORR: Match Rule C (Auth Anomaly + Suspicious Web)
    CORR->>CORR: Create/Update SecurityIncident (INC-2026-0001)
    CORR->>RISK: Request Risk Assessment
    RISK->>RISK: Compute Rule Points (+15 auth +25 web = 40.0)
    RISK->>ML: Query Feature Vector (12-dim behavioral features)
    ML-->>RISK: Return Anomaly Score (86.4/100, is_anomaly=True)
    RISK->>RISK: Hybrid Calc: (0.65*40.0) + (0.35*86.4) = 56.2 (HIGH)
    RISK->>AWARE: Trigger Intervention for Incident
    AWARE->>AWARE: Map Factors -> Phishing & Authentication Modules
    AWARE->>User: Assign Targeted Training & Quiz
    Analyst->>CORR: Investigate Incident Evidence & Timeline in SOC Dashboard
    User->>AWARE: Review Educational Body & Pass Quiz
    AWARE->>RISK: Record Passing Completion Outcome
```

