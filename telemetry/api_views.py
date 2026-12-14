import hmac
import json
import logging
from django.conf import settings
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from telemetry.services.adapters import TelemetryAdapterFactory
from telemetry.services.ingestion import IngestionService
from correlation.services.engine import CorrelationEngine
from integrations.models import IntegrationConfiguration, IntegrationType, ConnectionStatus

logger = logging.getLogger(__name__)
MAX_BATCH_SIZE = 200


def _is_authorized_collector(request) -> bool:
    """
    Authorizes either an authenticated security staff user or a collector
    presenting a valid X-Telemetry-Token matching settings.TELEMETRY_INGEST_TOKEN.
    """
    if request.user.is_authenticated and getattr(request.user, 'is_security_staff', False):
        return True

    configured_token = getattr(settings, 'TELEMETRY_INGEST_TOKEN', '')
    provided_token = request.headers.get('X-Telemetry-Token', '')
    if configured_token and provided_token:
        return hmac.compare_digest(configured_token, provided_token)

    return False


@csrf_exempt
@require_http_methods(["POST"])
def ingest_telemetry_api(request):
    """
    POST /telemetry/api/ingest/
    Accepts single or batched normalized-input events from Mode A (Sysmon Collector)
    or Mode B (Wazuh adapter) and routes them into the shared pipeline.
    """
    if not _is_authorized_collector(request):
        return JsonResponse(
            {'status': 'error', 'detail': 'Unauthorized. Valid X-Telemetry-Token or security staff session required.'},
            status=401
        )

    try:
        payload = json.loads(request.body.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JsonResponse({'status': 'error', 'detail': 'Invalid JSON payload.'}, status=400)

    if isinstance(payload, list):
        raw_events = payload
        correlate = True
    elif isinstance(payload, dict) and 'events' in payload:
        raw_events = payload.get('events', [])
        correlate = bool(payload.get('correlate', True))
    elif isinstance(payload, dict):
        raw_events = [payload]
        correlate = bool(payload.get('correlate', True))
    else:
        return JsonResponse({'status': 'error', 'detail': 'Payload must be an event object or list of events.'}, status=400)

    if not isinstance(raw_events, list) or len(raw_events) == 0:
        return JsonResponse({'status': 'error', 'detail': 'No events provided.'}, status=400)

    if len(raw_events) > MAX_BATCH_SIZE:
        return JsonResponse(
            {'status': 'error', 'detail': f'Batch size exceeds maximum limit of {MAX_BATCH_SIZE} events.'},
            status=400
        )

    ingested_count = 0
    deduplicated_count = 0
    event_ids = []

    for raw_ev in raw_events:
        if not isinstance(raw_ev, dict):
            continue
        normalized = TelemetryAdapterFactory.normalize(raw_ev, is_simulated=False)
        event_obj, created = IngestionService.ingest_event(normalized)
        if event_obj:
            event_ids.append(str(event_obj.id))
            if created:
                ingested_count += 1
            else:
                deduplicated_count += 1

    # Update Sysmon forwarder sync timestamp if configured
    IntegrationConfiguration.objects.filter(
        integration_type=IntegrationType.SYSMON_FORWARDER,
        enabled=True
    ).update(
        connection_status=ConnectionStatus.CONNECTED,
        last_successful_sync=timezone.now(),
        last_error_summary=''
    )

    incidents_count = 0
    if correlate and ingested_count > 0:
        incidents = CorrelationEngine.run_correlation(time_window_minutes=60, is_simulated=False)
        incidents_count = len(incidents)

    return JsonResponse({
        'status': 'ok',
        'telemetry_mode': getattr(settings, 'TELEMETRY_MODE', 'SYSMON'),
        'received': len(raw_events),
        'ingested': ingested_count,
        'deduplicated': deduplicated_count,
        'incidents_triggered': incidents_count,
        'event_ids': event_ids,
    }, status=201 if ingested_count > 0 else 200)


@require_http_methods(["GET"])
def telemetry_mode_status_api(request):
    """GET /telemetry/api/status/ - Returns current active telemetry mode."""
    if not _is_authorized_collector(request):
        return JsonResponse({'status': 'error', 'detail': 'Unauthorized.'}, status=401)
    return JsonResponse({
        'status': 'ok',
        'telemetry_mode': getattr(settings, 'TELEMETRY_MODE', 'SYSMON'),
    })

