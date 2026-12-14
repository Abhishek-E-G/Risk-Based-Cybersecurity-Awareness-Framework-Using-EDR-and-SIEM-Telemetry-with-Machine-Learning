# Dual-Mode Telemetry Setup: Mode A (Sysmon Collector) & Mode B (Wazuh)

This framework supports two interchangeable telemetry ingestion modes that feed into the exact same shared normalization, correlation, risk-scoring, ML, and awareness pipeline:

- **Mode A (Lightweight Development)**: Microsoft Sysmon + Windows Security Logs $\rightarrow$ `scripts/sysmon_collector.py` $\rightarrow$ Django `/telemetry/api/ingest/`
- **Mode B (Full SIEM Deployment)**: Wazuh Agent + Wazuh Manager/Indexer $\rightarrow$ `integrations/services/wazuh_client.py`

## 1. Source Adapter Architecture
Implemented in `telemetry/services/adapters.py`:
- `SysmonAdapter`: Converts lightweight collector JSON (`{"source": "sysmon", ...}`) into the canonical `SecurityEvent` schema.
- `WazuhAdapter`: Converts native Wazuh alert JSON into the exact same canonical `SecurityEvent` schema.
- `TelemetryAdapterFactory`: Automatically routes incoming events based on `source` or payload structure.

## 2. Running Mode A on Windows

### Step 1: Install Microsoft Sysmon
Download Sysmon from Microsoft Sysinternals and install it from an **Administrator PowerShell** prompt:
```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

### Step 2: Configure Environment Variables
Ensure `.env` contains:
```ini
TELEMETRY_MODE=SYSMON
TELEMETRY_INGEST_TOKEN=dev-sysmon-collector-token-2026
```

### Step 3: Start Django Server
```powershell
python manage.py runserver 127.0.0.1:8000
```

### Step 4: Run the Lightweight Python Collector
Open an **Administrator PowerShell** prompt (required to read Windows `Security` and `Sysmon/Operational` event channels):
```powershell
# Dry-run single poll (inspect parsed events without sending)
python scripts/sysmon_collector.py --once --dry-run

# Continuous live collection (polls every 10 seconds)
python scripts/sysmon_collector.py --interval 10
```

## 3. Switching to Mode B (Full Wazuh Deployment)
When deploying on a high-spec machine:
1. Deploy Wazuh Manager, Indexer, and Dashboard.
2. Update `TELEMETRY_MODE=WAZUH` and Wazuh credentials in `.env`.
3. Test connectivity under `/integrations/` in the Django UI.
The correlation rules, risk engine, Isolation Forest ML model, and awareness curriculum require zero changes.

