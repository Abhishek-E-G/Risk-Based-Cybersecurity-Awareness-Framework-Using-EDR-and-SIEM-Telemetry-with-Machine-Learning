import uuid
from django.db import models
from django.conf import settings
from django.utils import timezone

class EndpointStatus(models.TextChoices):
    ACTIVE = 'ACTIVE', 'Active / Reporting'
    DISCONNECTED = 'DISCONNECTED', 'Disconnected'
    NEVER_CONNECTED = 'NEVER_CONNECTED', 'Never Connected'
    PENDING = 'PENDING', 'Pending Agent Enrollment'


class TelemetrySource(models.TextChoices):
    WAZUH_AGENT = 'WAZUH_AGENT', 'Wazuh EDR Agent'
    SYSMON = 'SYSMON', 'Sysmon Windows Monitor'
    SIMULATION = 'SIMULATION', 'Simulation Telemetry'
    MANUAL = 'MANUAL', 'Manual Ingestion'


class Endpoint(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    hostname = models.CharField(max_length=255, db_index=True)
    agent_id = models.CharField(max_length=64, unique=True, db_index=True, help_text="Wazuh Agent ID or unique hardware GUID")
    operating_system = models.CharField(max_length=128, default='Windows 10/11 Enterprise')
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    assigned_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='endpoints',
        help_text="Primary user operating this workstation, where explicitly mapped"
    )
    status = models.CharField(
        max_length=32,
        choices=EndpointStatus.choices,
        default=EndpointStatus.ACTIVE
    )
    last_seen = models.DateTimeField(null=True, blank=True, db_index=True)
    telemetry_source = models.CharField(
        max_length=32,
        choices=TelemetrySource.choices,
        default=TelemetrySource.WAZUH_AGENT
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['hostname']
        indexes = [
            models.Index(fields=['agent_id']),
            models.Index(fields=['hostname']),
            models.Index(fields=['status']),
            models.Index(fields=['last_seen']),
        ]

    def __str__(self):
        user_label = self.assigned_user.username if self.assigned_user else "Unassigned / Shared"
        return f"{self.hostname} ({self.agent_id}) - {user_label}"

    @property
    def is_recently_active(self) -> bool:
        """Determines if the endpoint has reported within the last 30 minutes."""
        if not self.last_seen:
            return False
        return (timezone.now() - self.last_seen).total_seconds() < 1800

