from django.core.management.base import BaseCommand
from ml_engine.services.training_pipeline import MLTrainingPipeline

class Command(BaseCommand):
    help = "Train and register an Isolation Forest anomaly detection model."

    def add_arguments(self, parser):
        parser.add_argument('--version', type=str, default='1.0.0', help='Model version identifier')
        parser.add_argument('--contamination', type=float, default=0.05, help='Contamination rate (fraction of expected outliers)')
        parser.add_argument('--estimators', type=int, default=150, help='Number of isolation trees')
        parser.add_argument('--seed', type=int, default=42, help='Random seed for reproducible training')

    def handle(self, *args, **options):
        version = options['version']
        contamination = options['contamination']
        estimators = options['estimators']
        seed = options['seed']

        self.stdout.write(self.style.NOTICE(f"Training Isolation Forest model v{version}..."))
        model_version = MLTrainingPipeline.train_model(
            version_str=version,
            contamination=contamination,
            n_estimators=estimators,
            random_seed=seed
        )
        self.stdout.write(self.style.SUCCESS(
            f"Successfully trained and activated model version {model_version.version}!\n"
            f"Artifact saved: {model_version.artifact_path}\n"
            f"Sample count: {model_version.sample_count}"
        ))

