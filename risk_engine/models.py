import uuid
from django.db import models
from django.conf import settings
from django.utils import timezone
from endpoints.models import Endpoint
from incidents.models import SecurityIncident
from telemetry.models import SecurityEvent

class RiskLevel(models.TextChoices):
    LOW = 'LOW', 'Low (0-24)'
    MEDIUM = 'MEDIUM', 'Medium (25-49)'
    HIGH = 'HIGH', 'High (50-74)'
    CRITICAL = 'CRITICAL', 'Critical (75-100)'


class AssessmentMethod(models.TextChoices):
    RULE_ONLY = 'RULE_ONLY', 'Rule-Based Only'
    ML_ONLY = 'ML_ONLY', 'Machine Learning Anomaly Only'
    HYBRID = 'HYBRID', 'Hybrid (Rules + ML Anomaly)'


class RiskFactor(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    incident = models.ForeignKey(
        SecurityIncident,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='risk_factors'
    )
    event = models.ForeignKey(
        SecurityEvent,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='risk_factors'
    )
    factor_code = models.CharField(max_length=64, db_index=True)
    factor_name = models.CharField(max_length=150)
    description = models.TextField()
    contribution = models.FloatField(default=0.0, help_text="Points contributed to raw risk score")
    evidence_reference = models.CharField(max_length=255, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-contribution']

    def __str__(self):
        return f"{self.factor_name} (+{self.contribution:.1f} pts)"


class RiskAssessment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='risk_assessments'
    )
    endpoint = models.ForeignKey(
        Endpoint,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='risk_assessments'
    )
    incident = models.ForeignKey(
        SecurityIncident,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='risk_assessments'
    )
    session_reference = models.CharField(max_length=128, null=True, blank=True)
    risk_score = models.FloatField(default=0.0, db_index=True, help_text="Final bounded risk score [0, 100]")
    risk_level = models.CharField(max_length=32, choices=RiskLevel.choices, default=RiskLevel.LOW, db_index=True)
    rule_score = models.FloatField(default=0.0, help_text="Pure rule-based score [0, 100]")
    ml_anomaly_score = models.FloatField(null=True, blank=True, help_text="Normalized ML score [0, 100]")
    model_version = models.CharField(max_length=64, null=True, blank=True)
    assessment_method = models.CharField(
        max_length=32,
        choices=AssessmentMethod.choices,
        default=AssessmentMethod.RULE_ONLY
    )
    confidence_or_quality_metadata = models.JSONField(default=dict, blank=True)
    explanation = models.TextField(help_text="Human-readable transparent justification for risk score")
    assessed_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ['-assessed_at']
        indexes = [
            models.Index(fields=['user', 'assessed_at']),
            models.Index(fields=['endpoint', 'assessed_at']),
            models.Index(fields=['risk_level', 'risk_score']),
        ]

    def __str__(self):
        subject = self.user.username if self.user else (self.endpoint.hostname if self.endpoint else "General")
        return f"{subject} | Risk: {self.risk_score:.1f} ({self.risk_level}) [{self.assessment_method}]"


class BehavioralBaseline(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    subject_type = models.CharField(max_length=32, choices=[('USER', 'User Baseline'), ('ENDPOINT', 'Endpoint Baseline')])
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True, related_name='baselines')
    endpoint = models.ForeignKey(Endpoint, on_delete=models.CASCADE, null=True, blank=True, related_name='baselines')
    feature_name = models.CharField(max_length=128, db_index=True)
    baseline_value = models.FloatField(default=0.0)
    sample_count = models.IntegerField(default=0)
    baseline_period_start = models.DateTimeField()
    baseline_period_end = models.DateTimeField()
    model_or_baseline_version = models.CharField(max_length=64, default='v1.0')
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['feature_name']
        unique_together = ('subject_type', 'user', 'endpoint', 'feature_name')

    def __str__(self):
        target = self.user.username if self.user else (self.endpoint.hostname if self.endpoint else "Global")
        return f"{target} :: {self.feature_name} = {self.baseline_value:.2f}"

