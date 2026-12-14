# User Roles, Credentials & Access Control Matrix

This document lists all provisioned user accounts, role definitions, and backend-enforced access control cases for the **CyberAware Framework** (defined in [`accounts/models.py`](file:///d:/cyber-security/accounts/models.py) and [`accounts/permissions.py`](file:///d:/cyber-security/accounts/permissions.py)).

---

## 1. Provisioned User Accounts 

### Administrative & SOC Staff Accounts

| Username | Role | Department | Password | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `admin` | `SUPER_ADMIN` | SOC | `AdminPassword123!` | Full platform administration + Django `/admin/` superuser (`is_superuser=True`). |
| `sec_admin` | `SECURITY_ADMIN` | SOC | `SecAdminPassword123!` | Operational security administrator (users, endpoints, rules, Wazuh, ML, audit). |
| `sec_analyst` | `SECURITY_ANALYST` | SOC | `AnalystPassword123!` | SOC investigator (incident triage, telemetry monitoring, awareness management). |

### Monitored Employee Accounts (`NORMAL_USER`)

| Username | Full Name | Department | Workstation | Risk Score | Risk Level | Password |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `alice` | Alice Verma | Software Engineering | `ENG-WS-01` | `73.0` | `HIGH` | `UserPassword123!` |
| `rahul` | Rahul Sharma | Finance & Accounting | `FIN-WS-02` | `46.5` | `MEDIUM` | `UserPassword123!` |
| `priya` | Priya Nair | Human Resources | `HR-WS-03` | `43.5` | `MEDIUM` | `UserPassword123!` |
| `bob` | Bob Menon | Finance & Accounting | `FIN-WS-04` | `25.4` | `MEDIUM` | `UserPassword123!` |
| `sneha` | Sneha Kulkarni | Software Engineering | `ENG-WS-05` | `16.7` | `LOW` | `UserPassword123!` |
| `david` | David Joseph | Threat Intelligence | `CTI-WS-06` | `10.3` | `LOW` | `UserPassword123!` |
| `meera` | Meera Patel | Human Resources | `HR-WS-07` | `0.0` | `LOW` | `UserPassword123!` |
| `karthik` | Karthik Rao | Software Engineering | `ENG-WS-08` | `0.0` | `LOW` | `UserPassword123!` |

---

## 2. Role Hierarchy & Access Cases

Access control is enforced on the backend via `@security_admin_required` (`SECURITY_ADMIN`, `SUPER_ADMIN`), `@security_staff_required` (`SECURITY_ANALYST`, `SECURITY_ADMIN`, `SUPER_ADMIN`), and `@login_required`. Unauthorized requests return **HTTP 403 Forbidden**.

| Capability / Route | `SUPER_ADMIN` (`admin`) | `SECURITY_ADMIN` (`sec_admin`) | `SECURITY_ANALYST` (`sec_analyst`) | `NORMAL_USER` (`alice`, etc.) |
| :--- | :---: | :---: | :---: | :---: |
| **Personal Awareness & Quizzes** (`/awareness/`, `/training/`) | Manages Enterprise View | Manages Enterprise View | Manages Enterprise View | **Allowed (Own only)** |
| **Profile Management** (`/accounts/profile/`) | **Allowed** | **Allowed** | **Allowed** | **Allowed** |
| **Analyst SOC Workbench** (`/analytics/analyst-dashboard/`) | **Allowed** | **Allowed** | **Allowed** | Denied (`403`) |
| **Incidents List, Detail & Send Awareness** (`/incidents/`) | **Allowed** | **Allowed** | **Allowed** | Denied (`403`) |
| **Security Events & CSV Exports** (`/telemetry/`, `/analytics/export/`) | **Allowed** | **Allowed** | **Allowed** | Denied (`403`) |
| **View Endpoints & Risk Engine** (`/endpoints/`, `/risk/`) | **Allowed** | **Allowed** | **Allowed** | Denied (`403`) |
| **View ML Pipeline & Research Analytics** (`/ml/`, `/analytics/research/`) | **Allowed** | **Allowed** | **Allowed** | Denied (`403`) |
| **Awareness & Category CRUD + Proactive Assign** (`/awareness/create/`, `/categories/`, `/assign/`) | **Allowed** | **Allowed** | **Allowed** | Denied (`403`) |
| **SOC Admin Dashboard & User Risk Watchlist** (`/analytics/admin-dashboard/`) | **Allowed** | **Allowed** | Denied (`403`) | Denied (`403`) |
| **Enroll & Edit Endpoints** (`/endpoints/new/`, `/endpoints/<id>/edit/`) | **Allowed** | **Allowed** | Denied (`403`) | Denied (`403`) |
| **Correlation Rules CRUD & Trigger** (`/correlation/rules/`) | **Allowed** | **Allowed** | Denied (`403`) | Denied (`403`) |
| **Train & Activate ML Models** (`/ml/train/`, `/ml/activate/<id>/`) | **Allowed** | **Allowed** | Denied (`403`) | Denied (`403`) |
| **Wazuh / SIEM Integrations** (`/integrations/`) | **Allowed** | **Allowed** | Denied (`403`) | Denied (`403`) |
| **User & Role Management** (`/accounts/users/`) | **Allowed** | **Allowed** | Denied (`403`) | Denied (`403`) |
| **System Audit Logs** (`/audit/`) | **Allowed** | **Allowed** | Denied (`403`) | Denied (`403`) |
| **Django Superuser Admin** (`/admin/`) | **Full Superuser** | Staff (`is_staff=True`) | Staff (`is_staff=True`) | Denied |

---

## 3. Role Summaries

- **`NORMAL_USER`**: Restricted strictly to their own assigned awareness modules, educational content, and server-graded quizzes. They cannot view SOC alerts, risk scores, or other users' data.
- **`SECURITY_ANALYST`**: Focuses on daily SOC triage—investigating incidents, viewing telemetry/risk/ML/research dashboards, and authoring/assigning awareness training—without administrative access to system configuration.
- **`SECURITY_ADMIN`**: Holds full operational control over all analyst capabilities plus managing users/roles, enrolling endpoints, configuring correlation rules, managing Wazuh integrations, retraining ML models, and auditing system actions.
- **`SUPER_ADMIN`**: Holds all `SECURITY_ADMIN` permissions plus Django superuser privileges.
