# EDR and SIEM Telemetry Integration

## 1. Overview
The CyberAware Framework connects directly to Wazuh Manager and Wazuh Indexer through the authenticated client service in `integrations/services/wazuh_client.py`.

## 2. Supported Telemetry Interfaces
1. **Wazuh Manager REST API** (Port 55000):
   - Authenticates via `/security/user/authenticate` to acquire short-lived JWT tokens.
   - Retrieves active cluster information via `/manager/info`.
   - Fetches recent alert streams via `/alerts` using parameterized time filters.
2. **Wazuh Indexer / OpenSearch** (Port 9200):
   - Supports direct OpenSearch index queries on `wazuh-alerts-*` for high-throughput batch historical analysis.

## 3. Telemetry Ingestion Limitations & Evidence Attribution
Standard endpoint monitoring logs (e.g. Sysmon Event ID 22 for DNS queries or Event ID 3 for network connections) provide visibility into domains and IP connections, but do NOT provide complete HTTP/HTTPS URL path history due to TLS encryption unless an enterprise forward-proxy or browser security extension is deployed.

To reflect evidence accurately:
- **`DNS_LOOKUP_OBSERVED`**: Logged when only a domain query was detected (e.g. Sysmon Event ID 22).
- **`NETWORK_CONNECTION_OBSERVED`**: Logged when an IP socket connection was established without URL metadata.
- **`URL_ACCESS_CONFIRMED`**: Logged only when full URL string is recorded by a proxy or proxy log source.
- **`URL_REPUTATION_MATCH`**: Logged when a threat intelligence query matches the visited domain.
- **`MALICIOUS_URL_CONFIRMED_BY_SOURCE`**: Logged when threat intelligence confirms an active malicious host.

## 4. Credential Security
- Credentials (`WAZUH_API_USER`, `WAZUH_API_PASSWORD`) are retrieved strictly from environment variables or secure vault stores.
- Database records store only an indirect reference identifier (`authentication_reference`).
- All error logs sanitize payloads to ensure passwords and API keys are never exposed.

