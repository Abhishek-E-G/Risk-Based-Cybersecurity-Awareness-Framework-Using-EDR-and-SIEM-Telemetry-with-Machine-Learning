import hashlib
import logging
from typing import Dict, Any
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from telemetry.models import EventType, EventCategory, EventSeverity
from telemetry.services.normalizer import EventNormalizer

logger = logging.getLogger(__name__)


EVENT_TYPE_MAP = {
    'auth_failure': (EventType.AUTH_FAILURE, EventCategory.AUTHENTICATION),
    'auth_success': (EventType.AUTH_SUCCESS, EventCategory.AUTHENTICATION),
    'url_access': (EventType.URL_ACCESS, EventCategory.WEB_BROWSING),
    'dns_query': (EventType.URL_ACCESS, EventCategory.WEB_BROWSING),
    'process_creation': (EventType.PROCESS_CREATION, EventCategory.PROCESS_EXECUTION),
    'file_creation': (EventType.FILE_CREATION, EventCategory.FILE_ACTIVITY),
    'network_flow': (EventType.NETWORK_FLOW, EventCategory.NETWORK_ACTIVITY),
    'network_connection': (EventType.NETWORK_FLOW, EventCategory.NETWORK_ACTIVITY),
    'malware_alert': (EventType.MALWARE_ALERT, EventCategory.MALWARE_DETECTION),
}

SEVERITY_MAP = {
    'info': EventSeverity.INFO,
    'informational': EventSeverity.INFO,
    'low': EventSeverity.LOW,
    'medium': EventSeverity.MEDIUM,
    'high': EventSeverity.HIGH,
    'critical': EventSeverity.CRITICAL,
}


class BaseTelemetryAdapter:
    """Base interface for pluggable telemetry source adapters."""

    @classmethod
    def adapt(cls, raw_event: Dict[str, Any], is_simulated: bool = False) -> Dict[str, Any]:
        raise NotImplementedError("Subclasses must implement adapt().")


class SysmonAdapter(BaseTelemetryAdapter):
    """
    Adapter for Mode A (Lightweight Sysmon + Windows Security Log Collector).
    Converts the common lightweight collector payload into the canonical
    SecurityEvent schema used by IngestionService and CorrelationEngine.
    """

    @classmethod
    def adapt(cls, raw_event: Dict[str, Any], is_simulated: bool = False) -> Dict[str, Any]:
        raw_source = str(raw_event.get('source', 'sysmon')).lower()
        source_type = 'WINDOWS_EVENT_LOG' if 'security' in raw_source or 'windows' in raw_source else 'SYSMON'

        # Timestamp parsing with timezone awareness
        raw_ts = raw_event.get('timestamp') or raw_event.get('event_timestamp')
        event_timestamp = parse_datetime(str(raw_ts)) if raw_ts else None
        if event_timestamp is None:
            event_timestamp = timezone.now()
        elif timezone.is_naive(event_timestamp):
            event_timestamp = timezone.make_aware(event_timestamp, timezone.get_current_timezone())

        # Event type & category mapping
        raw_ev_type = str(raw_event.get('event_type', 'unknown')).lower().strip()
        event_type, event_category = EVENT_TYPE_MAP.get(
            raw_ev_type, (EventType.UNKNOWN, EventCategory.UNKNOWN)
        )

        # Severity normalization
        raw_sev = str(raw_event.get('severity', 'info')).lower().strip()
        severity = SEVERITY_MAP.get(raw_sev, EventSeverity.INFO)

        # User identity normalization (strip domain prefix e.g. CORP\student -> student)
        username = raw_event.get('user') or raw_event.get('username')
        if username and '\\' in username:
            username = username.split('\\')[-1]
        if username:
            username = str(username).strip() or None

        # Endpoint resolution fields
        hostname = str(raw_event.get('endpoint') or raw_event.get('hostname') or 'WINDOWS-PC').strip()
        agent_id = str(raw_event.get('agent_id') or f"sysmon-{hostname.lower()}").strip()

        # URL / DNS evidence attribution
        url = raw_event.get('url') or raw_event.get('domain') or raw_event.get('query_name')
        evidence_level = raw_event.get('evidence_level')
        if not evidence_level and event_type == EventType.URL_ACCESS and url:
            evidence_level = "URL_ACCESS_CONFIRMED" if str(url).startswith('http') else "DNS_LOOKUP_OBSERVED"

        # Deterministic source_event_id for deduplication
        source_event_id = raw_event.get('source_event_id') or raw_event.get('event_record_id')
        if not source_event_id:
            fingerprint = f"{source_type}:{hostname}:{event_type}:{username}:{event_timestamp.isoformat()}:{raw_event.get('process_name', '')}:{raw_event.get('file_path', '')}:{url or ''}"
            source_event_id = f"sysmon_{hashlib.sha256(fingerprint.encode('utf-8')).hexdigest()[:24]}"

        normalized_data = {
            'adapter': 'SysmonAdapter',
            'sysmon_event_id': raw_event.get('sysmon_event_id'),
            'evidence_level': evidence_level or 'ENDPOINT_LOG_OBSERVED',
            'command_line': raw_event.get('command_line'),
            'parent_process': raw_event.get('parent_process'),
        }

        return {
            'source_event_id': str(source_event_id),
            'source_type': source_type,
            'event_timestamp': event_timestamp,
            'username': username,
            'agent_id': agent_id,
            'hostname': hostname,
            'event_type': event_type,
            'event_category': event_category,
            'severity': severity,
            'source_ip': raw_event.get('source_ip'),
            'destination_ip': raw_event.get('destination_ip'),
            'url': url,
            'process_name': raw_event.get('process_name'),
            'file_path': raw_event.get('file_path'),
            'rule_id': str(raw_event.get('sysmon_event_id') or raw_event.get('rule_id') or ''),
            'raw_event_reference': raw_event,
            'normalized_data': normalized_data,
            'is_simulated': is_simulated,
        }


class WazuhAdapter(BaseTelemetryAdapter):
    """
    Adapter for Mode B (Full Wazuh SIEM/EDR Deployment).
    Delegates to EventNormalizer.normalize_wazuh_alert.
    """

    @classmethod
    def adapt(cls, raw_event: Dict[str, Any], is_simulated: bool = False) -> Dict[str, Any]:
        return EventNormalizer.normalize_wazuh_alert(raw_event, is_simulated=is_simulated)


class TelemetryAdapterFactory:
    """Routes incoming raw telemetry payloads to the appropriate source adapter."""

    @classmethod
    def normalize(cls, raw_event: Dict[str, Any], is_simulated: bool = False) -> Dict[str, Any]:
        source = str(raw_event.get('source', '')).lower().strip()
        if source in ('wazuh', 'wazuh_alert') or ('rule' in raw_event and 'agent' in raw_event):
            return WazuhAdapter.adapt(raw_event, is_simulated=is_simulated)
        if source in ('sysmon', 'windows_security', 'windows_event_log', 'collector'):
            return SysmonAdapter.adapt(raw_event, is_simulated=is_simulated)
        return EventNormalizer.normalize_generic_event(raw_event, is_simulated=is_simulated)

