import uuid
from django.db import models
from endpoints.models import Endpoint

class EventSeverity(models.TextChoices):
    INFO = 'INFO', 'Informational'
    LOW = 'LOW', 'Low'
    MEDIUM = 'MEDIUM', 'Medium'
    HIGH = 'HIGH', 'High'
    CRITICAL = 'CRITICAL', 'Critical'


class EventCategory(models.TextChoices):
    AUTHENTICATION = 'AUTHENTICATION', 'Authentication & Access'
    WEB_BROWSING = 'WEB_BROWSING', 'Web & URL Activity'
    PROCESS_EXECUTION = 'PROCESS_EXECUTION', 'Process Execution'
    FILE_ACTIVITY = 'FILE_ACTIVITY', 'File System Activity'
    NETWORK_ACTIVITY = 'NETWORK_ACTIVITY', 'Network Connection'
    MALWARE_DETECTION = 'MALWARE_DETECTION', 'Malware Detection'
    PERIPHERAL_MEDIA = 'PERIPHERAL_MEDIA', 'Removable Media / USB'
    UNKNOWN = 'UNKNOWN', 'Unknown / Generic'


class EventType(models.TextChoices):
    AUTH_FAILURE = 'AUTH_FAILURE', 'Failed Authentication'
    AUTH_SUCCESS = 'AUTH_SUCCESS', 'Successful Authentication'
    URL_ACCESS = 'URL_ACCESS', 'URL / Domain Access'
    PROCESS_CREATION = 'PROCESS_CREATION', 'Process Creation / Execution'
    FILE_CREATION = 'FILE_CREATION', 'File Creation / Download'
    NETWORK_FLOW = 'NETWORK_FLOW', 'Network Connection Flow'
    MALWARE_ALERT = 'MALWARE_ALERT', 'Malware / Exploit Alert'
    UNKNOWN = 'UNKNOWN', 'Unknown Event Type'


class ProcessingStatus(models.TextChoices):
    PENDING = 'PENDING', 'Pending Processing'
    NORMALIZED = 'NORMALIZED', 'Normalized'
    CORRELATED = 'CORRELATED', 'Correlated'
    SCORED = 'SCORED', 'Risk Scored'
    ARCHIVED = 'ARCHIVED', 'Archived'


class SimulationRun(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scenario_name = models.CharField(max_length=120, db_index=True)
    random_seed = models.IntegerField(null=True, blank=True)
    configuration = models.JSONField(default=dict, blank=True)
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=32, default='COMPLETED')
    generated_event_count = models.IntegerField(default=0)
    description = models.TextField(blank=True, default='')

    class Meta:
        ordering = ['-started_at']

    def __str__(self):
        return f"Simulation: {self.scenario_name} ({self.started_at.strftime('%Y-%m-%d %H:%M')})"


class SecurityEvent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    source_event_id = models.CharField(max_length=255, db_index=True)
    source_type = models.CharField(max_length=64, db_index=True)  # WAZUH_ALERT, SYSMON, SIMULATION
    event_timestamp = models.DateTimeField(db_index=True)
    ingestion_timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    username = models.CharField(max_length=150, null=True, blank=True, db_index=True)
    endpoint = models.ForeignKey(
        Endpoint,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='security_events'
    )
    event_type = models.CharField(max_length=64, choices=EventType.choices, default=EventType.UNKNOWN, db_index=True)
    event_category = models.CharField(max_length=64, choices=EventCategory.choices, default=EventCategory.UNKNOWN, db_index=True)
    severity = models.CharField(max_length=32, choices=EventSeverity.choices, default=EventSeverity.INFO, db_index=True)

    source_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    url = models.CharField(max_length=2048, null=True, blank=True)
    process_name = models.CharField(max_length=512, null=True, blank=True)
    file_path = models.CharField(max_length=1024, null=True, blank=True)
    rule_id = models.CharField(max_length=128, null=True, blank=True, db_index=True)

    raw_event_reference = models.JSONField(default=dict, blank=True)
    normalized_data = models.JSONField(default=dict, blank=True)

    simulation_run = models.ForeignKey(
        SimulationRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='events'
    )
    is_simulated = models.BooleanField(default=False, db_index=True)
    processing_status = models.CharField(
        max_length=32,
        choices=ProcessingStatus.choices,
        default=ProcessingStatus.NORMALIZED,
        db_index=True
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-event_timestamp']
        indexes = [
            models.Index(fields=['event_timestamp', 'endpoint']),
            models.Index(fields=['username', 'event_timestamp']),
            models.Index(fields=['event_category', 'severity']),
            models.Index(fields=['source_type', 'source_event_id']),
            models.Index(fields=['is_simulated', 'event_timestamp']),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=['source_type', 'source_event_id'],
                name='unique_source_event_deduplication'
            )
        ]

    def __str__(self):
        sim_flag = "[SIM] " if self.is_simulated else ""
        return f"{sim_flag}{self.event_type} | {self.username or 'No-User'} | {self.event_timestamp.strftime('%Y-%m-%d %H:%M:%S')}"

