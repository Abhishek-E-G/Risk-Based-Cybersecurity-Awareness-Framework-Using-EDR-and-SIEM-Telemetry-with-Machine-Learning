import uuid
from django.db import models
from django.conf import settings
from django.utils import timezone
from endpoints.models import Endpoint
from telemetry.models import SecurityEvent

class IncidentSeverity(models.TextChoices):
    LOW = 'LOW', 'Low'
    MEDIUM = 'MEDIUM', 'Medium'
    HIGH = 'HIGH', 'High'
    CRITICAL = 'CRITICAL', 'Critical'


class IncidentStatus(models.TextChoices):
    OPEN = 'OPEN', 'Open'
    INVESTIGATING = 'INVESTIGATING', 'Under Investigation'
    RESOLVED = 'RESOLVED', 'Resolved'
    FALSE_POSITIVE = 'FALSE_POSITIVE', 'False Positive'


class SecurityIncident(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    incident_key = models.CharField(max_length=64, unique=True, db_index=True)
    title = models.CharField(max_length=255)
    description = models.TextField()
    incident_type = models.CharField(max_length=128, db_index=True)
    severity = models.CharField(max_length=32, choices=IncidentSeverity.choices, default=IncidentSeverity.MEDIUM, db_index=True)
    status = models.CharField(max_length=32, choices=IncidentStatus.choices, default=IncidentStatus.OPEN, db_index=True)

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='incidents',
        help_text="Attributed user account when identity correlation succeeds"
    )
    endpoint = models.ForeignKey(
        Endpoint,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='incidents'
    )
    session_reference = models.CharField(max_length=128, null=True, blank=True)
    correlation_rule = models.CharField(max_length=128, db_index=True)

    first_seen = models.DateTimeField(db_index=True)
    last_seen = models.DateTimeField(db_index=True)

    risk_score = models.FloatField(default=0.0, db_index=True, help_text="Aggregated or hybrid risk score (0-100)")
    rule_score = models.FloatField(default=0.0, help_text="Pure rule-based risk score (0-100)")
    ml_anomaly_score = models.FloatField(null=True, blank=True, help_text="Normalized ML anomaly score (0-100)")

    assigned_analyst = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='assigned_incidents'
    )
    investigation_notes = models.TextField(blank=True, default='')
    resolution_summary = models.TextField(blank=True, default='')
    is_simulated = models.BooleanField(default=False, db_index=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-last_seen']
        indexes = [
            models.Index(fields=['status', 'severity']),
            models.Index(fields=['correlation_rule', 'status']),
            models.Index(fields=['is_simulated', 'status']),
            models.Index(fields=['user', 'last_seen']),
        ]

    def __str__(self):
        sim = "[SIM] " if self.is_simulated else ""
        return f"{sim}{self.incident_key}: {self.title} [{self.get_severity_display()}]"

    def mark_resolved(self, resolution_notes: str, analyst=None):
        self.status = IncidentStatus.RESOLVED
        self.resolution_summary = resolution_notes
        self.resolved_at = timezone.now()
        if analyst:
            self.assigned_analyst = analyst
        self.save()


class IncidentEvent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    incident = models.ForeignKey(
        SecurityIncident,
        on_delete=models.CASCADE,
        related_name='incident_events'
    )
    event = models.ForeignKey(
        SecurityEvent,
        on_delete=models.CASCADE,
        related_name='incident_memberships'
    )
    role_in_sequence = models.CharField(
        max_length=128,
        default='SUPPORTING_EVIDENCE',
        help_text="Role played by the event in correlation (e.g. FAILED_AUTH_CHAIN, MALICIOUS_URL_VISIT)"
    )
    contribution_weight = models.FloatField(default=1.0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['event__event_timestamp']
        unique_together = ('incident', 'event')

    def __str__(self):
        return f"{self.incident.incident_key} <- {self.event.event_type} ({self.role_in_sequence})"

