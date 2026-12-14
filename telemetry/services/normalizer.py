import logging
from typing import Dict, Any, Optional
from datetime import datetime
from django.utils import timezone
from django.utils.dateparse import parse_datetime

logger = logging.getLogger(__name__)

class EventNormalizer:
    """
    Normalizes heterogeneous telemetry events (Wazuh alerts, Sysmon logs, Windows Security events)
    into a structured dictionary aligned with SecurityEvent schema.
    """

    @classmethod
    def normalize_wazuh_alert(cls, alert: Dict[str, Any], is_simulated: bool = False) -> Dict[str, Any]:
        """Parses a native Wazuh alert JSON structure."""
        rule = alert.get('rule', {})
        rule_id = str(rule.get('id', ''))
        rule_description = rule.get('description', '')
        rule_level = rule.get('level', 0)

        # Severity mapping based on Wazuh rule level (0-15)
        severity = 'INFO'
        if rule_level >= 12:
            severity = 'CRITICAL'
        elif rule_level >= 8:
            severity = 'HIGH'
        elif rule_level >= 5:
            severity = 'MEDIUM'
        elif rule_level >= 3:
            severity = 'LOW'

        # Timestamp parsing
        raw_ts = alert.get('timestamp')
        event_timestamp = None
        if raw_ts:
            event_timestamp = parse_datetime(raw_ts)
        if not event_timestamp:
            event_timestamp = timezone.now()

        # Agent / Endpoint info
        agent = alert.get('agent', {})
        agent_id = str(agent.get('id', ''))
        hostname = agent.get('name', 'unknown-host')

        # Data fields (Sysmon / Windows Event Log / Web)
        data = alert.get('data', {})
        win = data.get('win', {})
        sysmon = win.get('eventdata', {})

        # Extract identity
        username = (
            sysmon.get('user') or
            sysmon.get('targetUserName') or
            data.get('srcuser') or
            data.get('dstuser') or
            None
        )
        if username and '\\' in username:
            username = username.split('\\')[-1]

        # Extract network details
        source_ip = sysmon.get('sourceIp') or data.get('srcip')
        destination_ip = sysmon.get('destinationIp') or data.get('dstip')

        # Extract process & file
        process_name = sysmon.get('image') or sysmon.get('processName') or data.get('process')
        file_path = sysmon.get('targetFilename') or sysmon.get('file') or data.get('file')

        # Extract URL / domain
        url = sysmon.get('queryName') or data.get('url') or data.get('domain')
        evidence_level = "OBSERVED"

        # Determine category and event_type
        groups = rule.get('groups', [])
        category = 'UNKNOWN'
        event_type = 'UNKNOWN'

        if any(g in ('authentication_failed', 'sshd_failed', 'invalid_login') for g in groups) or rule_id in ('5710', '5716', '60122'):
            category = 'AUTHENTICATION'
            event_type = 'AUTH_FAILURE'
        elif any(g in ('authentication_success', 'sshd_success') for g in groups) or rule_id in ('5715', '60106'):
            category = 'AUTHENTICATION'
            event_type = 'AUTH_SUCCESS'
        elif 'sysmon_event1' in groups or 'process_creation' in groups or process_name:
            category = 'PROCESS_EXECUTION'
            event_type = 'PROCESS_CREATION'
        elif 'sysmon_event11' in groups or file_path:
            category = 'FILE_ACTIVITY'
            event_type = 'FILE_CREATION'
        elif 'sysmon_event_22' in groups or 'dns' in groups or url:
            category = 'WEB_BROWSING'
            event_type = 'URL_ACCESS'
            evidence_level = "DNS_LOOKUP_OBSERVED" if not url.startswith('http') else "URL_ACCESS_CONFIRMED"
        elif any(g in ('malware', 'virus', 'rootkit') for g in groups):
            category = 'MALWARE_DETECTION'
            event_type = 'MALWARE_ALERT'

        normalized_data = {
            'rule_description': rule_description,
            'rule_level': rule_level,
            'groups': groups,
            'evidence_level': evidence_level,
            'agent_id': agent_id,
            'hostname': hostname,
        }

        return {
            'source_event_id': str(alert.get('id', alert.get('_id', f"wazuh_{timezone.now().timestamp()}"))),
            'source_type': 'WAZUH_ALERT',
            'event_timestamp': event_timestamp,
            'username': username,
            'agent_id': agent_id,
            'hostname': hostname,
            'event_type': event_type,
            'event_category': category,
            'severity': severity,
            'source_ip': source_ip,
            'destination_ip': destination_ip,
            'url': url,
            'process_name': process_name,
            'file_path': file_path,
            'rule_id': rule_id,
            'raw_event_reference': alert,
            'normalized_data': normalized_data,
            'is_simulated': is_simulated,
        }

    @classmethod
    def normalize_generic_event(cls, raw: Dict[str, Any], is_simulated: bool = False) -> Dict[str, Any]:
        """Normalizes simulated or custom ingested events with standard schema."""
        event_timestamp = raw.get('event_timestamp')
        if isinstance(event_timestamp, str):
            event_timestamp = parse_datetime(event_timestamp)
        if not event_timestamp:
            event_timestamp = timezone.now()

        return {
            'source_event_id': str(raw.get('source_event_id', f"gen_{timezone.now().timestamp()}")),
            'source_type': raw.get('source_type', 'SIMULATION' if is_simulated else 'MANUAL'),
            'event_timestamp': event_timestamp,
            'username': raw.get('username'),
            'agent_id': raw.get('agent_id', 'agent-sim-01'),
            'hostname': raw.get('hostname', 'SEC-RESEARCH-WS1'),
            'event_type': raw.get('event_type', 'UNKNOWN'),
            'event_category': raw.get('event_category', 'UNKNOWN'),
            'severity': raw.get('severity', 'INFO'),
            'source_ip': raw.get('source_ip'),
            'destination_ip': raw.get('destination_ip'),
            'url': raw.get('url'),
            'process_name': raw.get('process_name'),
            'file_path': raw.get('file_path'),
            'rule_id': raw.get('rule_id'),
            'raw_event_reference': raw.get('raw_event_reference', raw),
            'normalized_data': raw.get('normalized_data', {}),
            'is_simulated': is_simulated,
        }

