import os
from django.core.management.base import BaseCommand
from ml_engine.models import ModelVersion

class Command(BaseCommand):
    help = "Display inventory, active status, artifact existence, and parameters of all registered ML models."

    def handle(self, *args, **options):
        models = ModelVersion.objects.all().order_by('-created_at')
        if not models.exists():
            self.stdout.write(self.style.WARNING("No ML models currently registered in database."))
            return

        self.stdout.write(self.style.NOTICE(f"{'Version':<10} {'Status':<10} {'Algorithm':<32} {'Artifact Exists':<18} {'Sample Count':<12}"))
        self.stdout.write("-" * 84)

        for m in models:
            status = "ACTIVE" if m.is_active else "INACTIVE"
            exists = "YES" if os.path.exists(m.artifact_path) else "MISSING"
            self.stdout.write(f"{m.version:<10} {status:<10} {m.algorithm[:30]:<32} {exists:<18} {m.sample_count:<12}")

