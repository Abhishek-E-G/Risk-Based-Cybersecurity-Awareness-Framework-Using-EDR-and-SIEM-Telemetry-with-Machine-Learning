import uuid
from django.db import models

class CorrelationRuleConfig(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule_code = models.CharField(max_length=64, unique=True, help_text="e.g. RULE_A_FAILED_AUTH")
    name = models.CharField(max_length=150)
    description = models.TextField()
    time_window_minutes = models.IntegerField(default=15, help_text="Sliding time correlation window in minutes")
    threshold_count = models.IntegerField(default=5, help_text="Frequency threshold required to trigger rule")
    default_severity = models.CharField(max_length=32, default='MEDIUM')
    base_risk_contribution = models.FloatField(default=20.0)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['rule_code']
        verbose_name = 'Correlation Rule Configuration'
        verbose_name_plural = 'Correlation Rule Configurations'

    def __str__(self):
        status = "Enabled" if self.enabled else "Disabled"
        return f"{self.rule_code}: {self.name} [{status}]"

