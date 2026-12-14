import uuid
import logging
from datetime import timedelta
from typing import Dict, Any, List, Optional
from django.utils import timezone
from django.contrib.auth import get_user_model
from endpoints.models import Endpoint, EndpointStatus, TelemetrySource
from telemetry.models import SecurityEvent, SimulationRun, EventType, EventCategory, EventSeverity
from telemetry.services.ingestion import IngestionService
from correlation.services.engine import CorrelationEngine

logger = logging.getLogger(__name__)
User = get_user_model()

class ScenarioGenerator:
    """
    Deterministic research scenario generator executing Scenarios 1 through 7.
    Produces tagged synthetic telemetry (is_simulated=True), associates simulation runs,
    and triggers correlation and risk evaluation.
    """

    @classmethod
    def run_scenario(
        cls,
        scenario_key: str,
        target_username: str = "alice_research",
        target_hostname: str = "SEC-LAB-WS01",
        random_seed: int = 42
    ) -> Dict[str, Any]:
        """Executes a specific scenario and returns summary."""
        # Ensure test user and endpoint exist
        user, _ = User.objects.get_or_create(
            username=target_username,
            defaults={
                'email': f"{target_username}@enterprise.local",
                'first_name': target_username.capitalize(),
                'role': 'NORMAL_USER'
            }
        )
        endpoint, _ = Endpoint.objects.get_or_create(
            hostname=target_hostname,
            defaults={
                'agent_id': f"sim-agent-{target_hostname.lower()}",
                'operating_system': 'Windows 11 Enterprise (Monitored)',
                'assigned_user': user,
                'status': EndpointStatus.ACTIVE,
                'telemetry_source': TelemetrySource.SIMULATION,
                'last_seen': timezone.now()
            }
        )

        sim_run = SimulationRun.objects.create(
            scenario_name=scenario_key,
            random_seed=random_seed,
            configuration={'target_user': target_username, 'target_host': target_hostname},
            status='RUNNING'
        )

        scenario_map = {
            'normal': cls._scenario_1_normal,
            'repeated_login_failures': cls._scenario_2_failed_logins,
            'suspicious_url': cls._scenario_3_suspicious_url,
            'download_and_process': cls._scenario_4_download_and_process,
            'unusual_login_context': cls._scenario_5_unusual_context,
            'combined_sequence': cls._scenario_6_combined_sequence,
            'benign_anomaly': cls._scenario_7_benign_anomaly,
        }

        func = scenario_map.get(scenario_key)
        if not func:
            sim_run.status = 'FAILED'
            sim_run.description = f"Unknown scenario key: {scenario_key}"
            sim_run.save()
            return {'success': False, 'error': f"Unknown scenario '{scenario_key}'"}

        events_data = func(user, endpoint)
        created_events = []

        for ed in events_data:
            event, created = IngestionService.ingest_event(ed, simulation_run=sim_run)
            if created:
                created_events.append(event)

        sim_run.generated_event_count = len(created_events)
        sim_run.status = 'COMPLETED'
        sim_run.completed_at = timezone.now()
        sim_run.save()

        # Run correlation engine immediately on simulated events
        incidents = CorrelationEngine.run_correlation(time_window_minutes=120, is_simulated=True)

        return {
            'success': True,
            'scenario': scenario_key,
            'events_generated': len(created_events),
            'incidents_correlated': len(incidents),
            'simulation_run_id': str(sim_run.id)
        }

    @classmethod
    def _scenario_1_normal(cls, user: User, endpoint: Endpoint) -> List[Dict[str, Any]]:
        """Scenario 1: Normal operational activity."""
        base_time = timezone.now() - timedelta(minutes=45)
        return [
            {
                'source_event_id': f"sim_norm_auth_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time,
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.AUTH_SUCCESS,
                'event_category': EventCategory.AUTHENTICATION,
                'severity': EventSeverity.INFO,
                'is_simulated': True,
            },
            {
                'source_event_id': f"sim_norm_proc_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time + timedelta(minutes=5),
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.PROCESS_CREATION,
                'event_category': EventCategory.PROCESS_EXECUTION,
                'severity': EventSeverity.INFO,
                'process_name': 'explorer.exe',
                'is_simulated': True,
            },
            {
                'source_event_id': f"sim_norm_net_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time + timedelta(minutes=10),
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.NETWORK_FLOW,
                'event_category': EventCategory.NETWORK_ACTIVITY,
                'severity': EventSeverity.INFO,
                'url': 'https://portal.office.com',
                'is_simulated': True,
            }
        ]

    @classmethod
    def _scenario_2_failed_logins(cls, user: User, endpoint: Endpoint) -> List[Dict[str, Any]]:
        """Scenario 2: Repeated failed logins followed by a successful login."""
        base_time = timezone.now() - timedelta(minutes=12)
        events = []
        for i in range(5):
            events.append({
                'source_event_id': f"sim_fail_{i}_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time + timedelta(seconds=i * 20),
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.AUTH_FAILURE,
                'event_category': EventCategory.AUTHENTICATION,
                'severity': EventSeverity.LOW,
                'rule_id': '60122',
                'is_simulated': True,
            })
        # Subsequent successful login
        events.append({
            'source_event_id': f"sim_succ_{uuid.uuid4().hex[:8]}",
            'source_type': 'SIMULATION',
            'event_timestamp': base_time + timedelta(seconds=140),
            'username': user.username,
            'agent_id': endpoint.agent_id,
            'hostname': endpoint.hostname,
            'event_type': EventType.AUTH_SUCCESS,
            'event_category': EventCategory.AUTHENTICATION,
            'severity': EventSeverity.INFO,
            'rule_id': '60106',
            'is_simulated': True,
        })
        return events

    @classmethod
    def _scenario_3_suspicious_url(cls, user: User, endpoint: Endpoint) -> List[Dict[str, Any]]:
        """Scenario 3: Controlled URL or domain indicator from reserved test domain."""
        base_time = timezone.now() - timedelta(minutes=20)
        return [
            {
                'source_event_id': f"sim_url_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time,
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.URL_ACCESS,
                'event_category': EventCategory.WEB_BROWSING,
                'severity': EventSeverity.HIGH,
                'url': 'https://sso-update-credential.phish-portal.example.test/auth',
                'normalized_data': {'evidence_level': 'URL_REPUTATION_MATCH'},
                'rule_id': '100201',
                'is_simulated': True,
            }
        ]

    @classmethod
    def _scenario_4_download_and_process(cls, user: User, endpoint: Endpoint) -> List[Dict[str, Any]]:
        """Scenario 4: File download / creation followed by suspicious process execution."""
        base_time = timezone.now() - timedelta(minutes=10)
        return [
            {
                'source_event_id': f"sim_file_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time,
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.FILE_CREATION,
                'event_category': EventCategory.FILE_ACTIVITY,
                'severity': EventSeverity.MEDIUM,
                'file_path': 'C:\\Users\\alice\\Downloads\\Invoice_May2026.pdf.exe',
                'rule_id': '100311',
                'is_simulated': True,
            },
            {
                'source_event_id': f"sim_proc_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time + timedelta(minutes=2),
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.PROCESS_CREATION,
                'event_category': EventCategory.PROCESS_EXECUTION,
                'severity': EventSeverity.HIGH,
                'process_name': 'powershell.exe -ExecutionPolicy Bypass -Command Invoke-RestMethod',
                'rule_id': '100312',
                'is_simulated': True,
            }
        ]

    @classmethod
    def _scenario_5_unusual_context(cls, user: User, endpoint: Endpoint) -> List[Dict[str, Any]]:
        """Scenario 5: Login outside baseline hours."""
        # Simulated timestamp at 2:15 AM
        now = timezone.now()
        night_time = now.replace(hour=2, minute=15, second=0, microsecond=0)
        return [
            {
                'source_event_id': f"sim_offhours_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': night_time,
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.AUTH_SUCCESS,
                'event_category': EventCategory.AUTHENTICATION,
                'severity': EventSeverity.LOW,
                'rule_id': '60106',
                'is_simulated': True,
            }
        ]

    @classmethod
    def _scenario_6_combined_sequence(cls, user: User, endpoint: Endpoint) -> List[Dict[str, Any]]:
        """
        Scenario 6: Core Master Use Case
        5 failed logins -> 1 success login -> malicious URL -> file creation -> process execution.
        """
        base_time = timezone.now() - timedelta(minutes=15)
        events = []
        # 5 failed logins within 2 minutes
        for i in range(5):
            events.append({
                'source_event_id': f"sim_comb_fail_{i}_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time + timedelta(seconds=i * 20),
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.AUTH_FAILURE,
                'event_category': EventCategory.AUTHENTICATION,
                'severity': EventSeverity.LOW,
                'rule_id': '60122',
                'is_simulated': True,
            })

        # Successful login shortly after
        success_ts = base_time + timedelta(minutes=3)
        events.append({
            'source_event_id': f"sim_comb_succ_{uuid.uuid4().hex[:8]}",
            'source_type': 'SIMULATION',
            'event_timestamp': success_ts,
            'username': user.username,
            'agent_id': endpoint.agent_id,
            'hostname': endpoint.hostname,
            'event_type': EventType.AUTH_SUCCESS,
            'event_category': EventCategory.AUTHENTICATION,
            'severity': EventSeverity.INFO,
            'rule_id': '60106',
            'is_simulated': True,
        })

        # Access to malicious test URL
        url_ts = success_ts + timedelta(minutes=2)
        events.append({
            'source_event_id': f"sim_comb_url_{uuid.uuid4().hex[:8]}",
            'source_type': 'SIMULATION',
            'event_timestamp': url_ts,
            'username': user.username,
            'agent_id': endpoint.agent_id,
            'hostname': endpoint.hostname,
            'event_type': EventType.URL_ACCESS,
            'event_category': EventCategory.WEB_BROWSING,
            'severity': EventSeverity.HIGH,
            'url': 'https://sso-verification.malicious-domain.example.test/payload.zip',
            'normalized_data': {'evidence_level': 'MALICIOUS_URL_CONFIRMED_BY_SOURCE'},
            'rule_id': '100401',
            'is_simulated': True,
        })

        # File creation / download
        file_ts = url_ts + timedelta(minutes=1)
        events.append({
            'source_event_id': f"sim_comb_file_{uuid.uuid4().hex[:8]}",
            'source_type': 'SIMULATION',
            'event_timestamp': file_ts,
            'username': user.username,
            'agent_id': endpoint.agent_id,
            'hostname': endpoint.hostname,
            'event_type': EventType.FILE_CREATION,
            'event_category': EventCategory.FILE_ACTIVITY,
            'severity': EventSeverity.HIGH,
            'file_path': 'C:\\Users\\alice\\Downloads\\SecurityUpdate_Patch.exe',
            'rule_id': '100402',
            'is_simulated': True,
        })

        # Suspicious process execution
        proc_ts = file_ts + timedelta(minutes=1)
        events.append({
            'source_event_id': f"sim_comb_proc_{uuid.uuid4().hex[:8]}",
            'source_type': 'SIMULATION',
            'event_timestamp': proc_ts,
            'username': user.username,
            'agent_id': endpoint.agent_id,
            'hostname': endpoint.hostname,
            'event_type': EventType.PROCESS_CREATION,
            'event_category': EventCategory.PROCESS_EXECUTION,
            'severity': EventSeverity.CRITICAL,
            'process_name': 'cmd.exe /c start SecurityUpdate_Patch.exe -connect 198.51.100.22',
            'rule_id': '100403',
            'is_simulated': True,
        })

        return events

    @classmethod
    def _scenario_7_benign_anomaly(cls, user: User, endpoint: Endpoint) -> List[Dict[str, Any]]:
        """Scenario 7: Benign unusual behavior (e.g. Developer running unusual build script)."""
        base_time = timezone.now() - timedelta(minutes=25)
        return [
            {
                'source_event_id': f"sim_benign_auth_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time,
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.AUTH_SUCCESS,
                'event_category': EventCategory.AUTHENTICATION,
                'severity': EventSeverity.INFO,
                'is_simulated': True,
            },
            {
                'source_event_id': f"sim_benign_proc_{uuid.uuid4().hex[:8]}",
                'source_type': 'SIMULATION',
                'event_timestamp': base_time + timedelta(minutes=5),
                'username': user.username,
                'agent_id': endpoint.agent_id,
                'hostname': endpoint.hostname,
                'event_type': EventType.PROCESS_CREATION,
                'event_category': EventCategory.PROCESS_EXECUTION,
                'severity': EventSeverity.LOW,
                'process_name': 'python.exe -m pytest tests/ --verbose',
                'is_simulated': True,
            }
        ]

