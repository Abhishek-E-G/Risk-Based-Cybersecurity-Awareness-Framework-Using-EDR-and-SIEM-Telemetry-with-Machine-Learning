import uuid
from django.db import models
from django.utils import timezone

class ModelVersion(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    model_name = models.CharField(max_length=120)
    algorithm = models.CharField(max_length=120, default='Isolation Forest (scikit-learn)')
    version = models.CharField(max_length=32, unique=True)
    feature_schema_version = models.CharField(max_length=64, default='v1_12features')
    artifact_path = models.CharField(max_length=512)
    training_dataset_reference = models.CharField(max_length=255)
    sample_count = models.IntegerField(default=0)
    parameters = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        active_tag = " [ACTIVE]" if self.is_active else ""
        return f"{self.model_name} v{self.version}{active_tag}"

    def set_as_active(self):
        ModelVersion.objects.exclude(id=self.id).update(is_active=False)
        self.is_active = True
        self.save(update_fields=['is_active'])


class ModelEvaluation(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    model_version = models.ForeignKey(
        ModelVersion,
        on_delete=models.CASCADE,
        related_name='evaluations'
    )
    dataset_reference = models.CharField(max_length=255)
    evaluation_date = models.DateTimeField(default=timezone.now)
    precision = models.FloatField(null=True, blank=True)
    recall = models.FloatField(null=True, blank=True)
    f1_score = models.FloatField(null=True, blank=True)
    false_positive_rate = models.FloatField(null=True, blank=True)
    confusion_matrix = models.JSONField(default=dict, blank=True)
    anomaly_score_distribution = models.JSONField(default=dict, blank=True)
    notes = models.TextField(blank=True, default='')

    class Meta:
        ordering = ['-evaluation_date']

    def __str__(self):
        f1_str = f"F1: {self.f1_score:.3f}" if self.f1_score is not None else "Unsupervised Dist"
        return f"Eval for {self.model_version.version} ({f1_str})"

