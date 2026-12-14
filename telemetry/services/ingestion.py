import logging
from typing import Dict, Any, Optional, Tuple
from django.db import IntegrityError, transaction
from django.utils import timezone
from endpoints.models import Endpoint, EndpointStatus
from telemetry.models import SecurityEvent, SimulationRun

logger = logging.getLogger(__name__)

class IngestionService:
    """
    Handles ingestion of normalized telemetry events into PostgreSQL database,
    ensuring endpoint resolution, deduplication, and atomic persistence.
    """

    @classmethod
    def ingest_event(
        cls,
        normalized_data: Dict[str, Any],
        simulation_run: Optional[SimulationRun] = None,
        auto_correlate: bool = False
    ) -> Tuple[Optional[SecurityEvent], bool]:
        """
        Persists a single event. Returns (SecurityEvent, created_boolean).
        Deduplicates if (source_type, source_event_id) already exists.
        """
        source_type = normalized_data.get('source_type', 'UNKNOWN')
        source_event_id = str(normalized_data.get('source_event_id', ''))

        # Check existing for deduplication
        existing = SecurityEvent.objects.filter(source_type=source_type, source_event_id=source_event_id).first()
        if existing:
            return existing, False

        # Endpoint resolution
        endpoint = None
        agent_id = normalized_data.get('agent_id')
        hostname = normalized_data.get('hostname')
        if agent_id:
            endpoint = Endpoint.objects.filter(agent_id=agent_id).first()
            if not endpoint and hostname:
                endpoint = Endpoint.objects.filter(hostname=hostname).first()
            if not endpoint and (agent_id or hostname):
                # Auto-enroll discovered endpoint
                endpoint = Endpoint.objects.create(
                    hostname=hostname or f"host-{agent_id}",
                    agent_id=agent_id,
                    status=EndpointStatus.ACTIVE,
                    last_seen=normalized_data.get('event_timestamp', timezone.now()),
                    telemetry_source=source_type
                )
        if endpoint:
            endpoint.last_seen = normalized_data.get('event_timestamp', timezone.now())
            endpoint.status = EndpointStatus.ACTIVE
            endpoint.save(update_fields=['last_seen', 'status'])

        event = SecurityEvent(
            source_event_id=source_event_id,
            source_type=source_type,
            event_timestamp=normalized_data.get('event_timestamp', timezone.now()),
            username=normalized_data.get('username'),
            endpoint=endpoint,
            event_type=normalized_data.get('event_type', 'UNKNOWN'),
            event_category=normalized_data.get('event_category', 'UNKNOWN'),
            severity=normalized_data.get('severity', 'INFO'),
            source_ip=normalized_data.get('source_ip'),
            destination_ip=normalized_data.get('destination_ip'),
            url=normalized_data.get('url'),
            process_name=normalized_data.get('process_name'),
            file_path=normalized_data.get('file_path'),
            rule_id=normalized_data.get('rule_id'),
            raw_event_reference=normalized_data.get('raw_event_reference', {}),
            normalized_data=normalized_data.get('normalized_data', {}),
            simulation_run=simulation_run,
            is_simulated=normalized_data.get('is_simulated', False),
            processing_status='NORMALIZED'
        )
        try:
            event.save()
            return event, True
        except IntegrityError:
            return SecurityEvent.objects.filter(source_type=source_type, source_event_id=source_event_id).first(), False

