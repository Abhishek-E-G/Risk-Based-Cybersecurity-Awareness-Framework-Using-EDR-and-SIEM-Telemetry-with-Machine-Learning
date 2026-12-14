import json
from django.core.management.base import BaseCommand
from ml_engine.models import ModelVersion, ModelEvaluation
from ml_engine.services.inference import MLInferenceService

class Command(BaseCommand):
    help = "Evaluate the currently active anomaly detection model and display validation metrics."

    def handle(self, *args, **options):
        active_ver = ModelVersion.objects.filter(is_active=True).first()
        if not active_ver:
            self.stdout.write(self.style.ERROR("No active machine-learning model found in database."))
            return

        self.stdout.write(self.style.NOTICE(f"Active Model: {active_ver.model_name} (v{active_ver.version})"))
        self.stdout.write(f"Algorithm: {active_ver.algorithm}")
        self.stdout.write(f"Feature Schema: {active_ver.feature_schema_version}")
        self.stdout.write(f"Artifact Path: {active_ver.artifact_path}")

        eval_rec = active_ver.evaluations.order_by('-evaluation_date').first()
        if eval_rec:
            self.stdout.write(self.style.SUCCESS("\n--- Evaluation Metrics ---"))
            self.stdout.write(f"Dataset Reference: {eval_rec.dataset_reference}")
            self.stdout.write(f"Precision:         {eval_rec.precision:.4f}" if eval_rec.precision is not None else "Precision: N/A")
            self.stdout.write(f"Recall:            {eval_rec.recall:.4f}" if eval_rec.recall is not None else "Recall: N/A")
            self.stdout.write(f"F1-Score:          {eval_rec.f1_score:.4f}" if eval_rec.f1_score is not None else "F1: N/A")
            self.stdout.write(f"False Positive Rt: {eval_rec.false_positive_rate:.4f}" if eval_rec.false_positive_rate is not None else "FPR: N/A")
            self.stdout.write(f"Confusion Matrix:  {json.dumps(eval_rec.confusion_matrix, indent=2)}")
        else:
            self.stdout.write(self.style.WARNING("No historical evaluations recorded for this model version."))

