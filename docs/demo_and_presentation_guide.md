# Live Demo Playbook & Presentation Guide

This guide provides a step-by-step walkthrough for demonstrating the **CyberAware Framework** live (using both **Mode A: Real Sysmon Telemetry** and **Research Simulation Mode**) along with clear explanations for both non-technical and technical audiences.

---

## 1. Pre-Demo Setup Checklist

Open two PowerShell terminals and one browser window:

1. **Terminal 1 — Start the Django Application**:
   ```powershell
   cd d:\cyber-security
   python manage.py runserver 127.0.0.1:8000
   ```
2. **Terminal 2 (Run as Administrator) — Start the Live Sysmon Collector**:
   ```powershell
   cd d:\cyber-security
   python scripts/sysmon_collector.py --interval 5
   ```
   *(Ensure `Sysmon64` is running via `Get-Service Sysmon*`).*
3. **Browser**: Open `http://127.0.0.1:8000/accounts/login/`.

---

## 2. Step-by-Step Live Demo Script (5–7 Minutes)

### Step A: Prove Real-Time Endpoint Telemetry (Mode A)
1. Sign in as **`admin`** (`AdminPassword123!`).
2. Navigate to **Monitored Endpoints** (`/endpoints/`) and point out your live workstation (e.g., `Lenovo`) showing **`ACTIVE`** status.
3. Navigate to **Security Events** (`/telemetry/?mode=live`) to display live `SYSMON` events ingested from your laptop.
4. *(Live Trigger)* Run this harmless command in PowerShell to generate a real Sysmon Event ID 22 (DNS query) and Event ID 1 (Process creation):
   ```powershell
   Resolve-DnsName -Name "phish-demo.example.test" -ErrorAction SilentlyContinue
   ```
5. Wait ~5–10 seconds, refresh `/telemetry/?mode=live`, and show the new event captured in real time.

### Step B: Demonstrate Multi-Stage Attack Correlation (Simulation Mode)
Explain to the audience: *"We never execute real malware during a live demo, so we use our isolated Research Simulation Mode (`is_simulated=True`) to replay a 5-stage attack chain."*

1. Run the combined scenario targeting `alice`:
   ```powershell
   python manage.py generate_scenario --scenario combined_sequence --user alice
   ```
2. Navigate to **Incidents** (`/incidents/`) and open the newly created **`SIM`** incident (`INC-2026-XXXX`).
3. Walk through the **Chronological Correlated Evidence Timeline**:
   - 5 failed logins $\rightarrow$ 1 successful login $\rightarrow$ flagged `malicious-domain.example.test` access $\rightarrow$ `SecurityUpdate_Patch.exe` file creation $\rightarrow$ `cmd.exe` process execution.

### Step C: Explain Hybrid Risk Scoring & Machine Learning
On the **Incident Detail** page (and under **ML Anomaly Pipeline** `/ml/`):
1. Point out the **Explainable Contributing Risk Factors** (`+10`–`+25` pts for failed auth bursts, `+30` pts for malicious URL, `+15` pts for suspicious download, `+20` pts for process execution).
2. Point out the **ML Anomaly Score** produced by the active **Isolation Forest (`v1.0.0`)** model over 12 behavioral features.
3. Highlight the **Hybrid Score** formula:
   $$\text{Risk}_{\text{hybrid}} = 0.65 \cdot \text{Score}_{\text{rule}} + 0.35 \cdot \text{Score}_{\text{ML}}$$

### Step D: Show Personalized Awareness & Quiz Remediation (End-User View)
1. Sign out of `admin` and sign in as **`alice`** (`UserPassword123!`).
2. You are routed to her **Awareness Center** (`/awareness/`).
3. Highlight the **Triggering Reason** box: the system assigned *Spear-Phishing* / *Safe File Handling* modules **specifically because of her correlated incident**, rather than generic annual training.
4. Click **Start Training & Quiz** $\rightarrow$ review the educational module $\rightarrow$ click **Proceed to Knowledge Assessment Quiz** $\rightarrow$ submit answers.
5. Show the **server-graded result** ($\ge 70\%$ passing threshold) and confirm the assignment status flips to **`Completed`**.

### Step E: Show Executive & Research Analytics
1. Sign back in as **`admin`**.
2. Open **SOC Admin** (`/analytics/admin-dashboard/`) to show updated Chart.js visualizations and the **Awareness Completion** rate.
3. Open **Research Analytics** (`/analytics/research/`) to show the comparative benchmark (**Rule-Only** vs. **ML-Only** vs. **Hybrid** F1-Score `0.906`) and the **Confusion Matrix**.

---

## 3. How to Explain the Project Clearly

### Non-Technical Explanation (30-Second Pitch)
> *"Normally, organizations give every employee the same generic cybersecurity training once a year, and most people forget it. Our project makes cybersecurity training smart and personalized. It monitors real computer activity in the background—such as repeated wrong passwords, risky websites, or suspicious downloads. Using security rules combined with Machine Learning, it calculates a risk score for that user. Whenever someone exhibits risky behavior, the system immediately assigns a short training module and quiz on the exact mistake they made, then tracks whether they pass."*

### Technical Explanation (For Examiners & Engineers)
> *"This is a closed-loop, risk-adaptive cybersecurity awareness framework built with Django, PostgreSQL, and Scikit-learn:*
> 1. ***Dual-Mode Telemetry**: Supports lightweight local collection via **Sysmon + Windows Security Logs** (Mode A) as well as enterprise **Wazuh SIEM/EDR** integration (Mode B) through a unified adapter layer (`SysmonAdapter` / `WazuhAdapter`).*
> 2. ***Normalization & Correlation**: Incoming logs are deduplicated and correlated across sliding time windows using 7 multi-event rules (Rules A–G).*
> 3. ***Hybrid Risk Engine**: Incidents are scored using deterministic rule weights ($\alpha = 0.65$) combined with an unsupervised **Isolation Forest** anomaly score ($\beta = 0.35$) extracted from 12 behavioral features.*
> 4. ***Targeted Remediation**: Risk factors map automatically to relevant awareness modules and server-graded quizzes, closing the loop between SOC detection and human-factor risk reduction."*

---

## 4. Quick Demo Reference Table

| Item | Details |
| :--- | :--- |
| **Admin Login** | `admin` / `AdminPassword123!` |
| **Security Analyst Login** | `sec_analyst` / `AnalystPassword123!` |
| **Employee Login** | `alice` / `UserPassword123!` |
| **Live Events URL** | `http://127.0.0.1:8000/telemetry/?mode=live` |
| **Generate Combined Demo** | `python manage.py generate_scenario --scenario combined_sequence --user alice` |
| **Clean Up Simulation Only** | `python manage.py cleanup_simulation --force` *(never deletes live Sysmon telemetry)* |

