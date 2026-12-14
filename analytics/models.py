import uuid
from django.db import models
from django.utils import timezone

class ResearchExperiment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    experiment_name = models.CharField(max_length=150, db_index=True)
    scenario_or_dataset = models.CharField(max_length=150)
    data_source = models.CharField(max_length=64, choices=[('LIVE_TELEMETRY', 'Live SIEM / Wazuh Telemetry'), ('SIMULATION_SUITE', 'Research Simulation Suite'), ('HYBRID_LAB', 'Hybrid Lab Dataset')])
    dataset_size = models.IntegerField(default=0)
    ground_truth_definition = models.TextField()
    model_version = models.CharField(max_length=64, blank=True, default='')
    rule_configuration = models.JSONField(default=dict, blank=True)
    thresholds = models.JSONField(default=dict, blank=True)
    evaluation_period = models.CharField(max_length=120, default='Sliding 24-Hour Experimental Window')

    # Measured Comparative Metrics
    rule_only_precision = models.FloatField(null=True, blank=True)
    rule_only_recall = models.FloatField(null=True, blank=True)
    rule_only_f1 = models.FloatField(null=True, blank=True)

    ml_only_precision = models.FloatField(null=True, blank=True)
    ml_only_recall = models.FloatField(null=True, blank=True)
    ml_only_f1 = models.FloatField(null=True, blank=True)

    hybrid_precision = models.FloatField(null=True, blank=True)
    hybrid_recall = models.FloatField(null=True, blank=True)
    hybrid_f1 = models.FloatField(null=True, blank=True)
    hybrid_false_positive_rate = models.FloatField(null=True, blank=True)

    avg_processing_latency_ms = models.FloatField(default=0.0)
    awareness_pass_rate_pre = models.FloatField(null=True, blank=True)
    awareness_pass_rate_post = models.FloatField(null=True, blank=True)

    notes = models.TextField(blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"Experiment: {self.experiment_name} ({self.created_at.strftime('%Y-%m-%d')})"

