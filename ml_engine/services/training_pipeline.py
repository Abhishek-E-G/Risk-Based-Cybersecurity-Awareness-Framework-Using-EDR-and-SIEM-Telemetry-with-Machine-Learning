import os
import joblib
import logging
import numpy as np
import pandas as pd
from typing import Dict, Any, Optional, Tuple
from datetime import datetime
from django.conf import settings
from django.utils import timezone
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from ml_engine.models import ModelVersion, ModelEvaluation
from .feature_extractor import FeatureExtractor, FEATURE_NAMES, FEATURE_SCHEMA_VERSION

logger = logging.getLogger(__name__)

class MLTrainingPipeline:
    """
    Supervises training, evaluation, artifact persistence, and model registration
    for behavioral anomaly detection using Scikit-Learn Isolation Forest.
    """

    @classmethod
    def generate_baseline_research_dataset(cls, sample_count: int = 500, random_seed: int = 42) -> Tuple[pd.DataFrame, pd.Series]:
        """
        Generates a controlled, statistically sound synthetic behavioral baseline dataset
        representing normal employee operations with 5% injected anomalous outlier behaviors
        for ground-truth validation.
        """
        rng = np.random.default_rng(random_seed)
        normal_count = int(sample_count * 0.95)
        anomaly_count = sample_count - normal_count

        # Normal activity distributions
        normal_data = {
            "failed_login_count": rng.integers(0, 3, size=normal_count),
            "successful_login_count": rng.integers(1, 10, size=normal_count),
            "ratio_failed_to_successful": rng.uniform(0.0, 0.5, size=normal_count),
            "auth_failures_5min": rng.integers(0, 2, size=normal_count),
            "off_hours_login_indicator": rng.choice([0.0, 1.0], size=normal_count, p=[0.96, 0.04]),
            "unique_endpoints_used": rng.integers(1, 2, size=normal_count),
            "network_connection_count": rng.integers(5, 50, size=normal_count),
            "dns_or_url_alert_count": rng.integers(0, 2, size=normal_count),
            "suspicious_process_count": np.zeros(normal_count),
            "suspicious_file_count": rng.integers(0, 2, size=normal_count),
            "edr_alert_count": np.zeros(normal_count),
            "distinct_event_categories": rng.integers(1, 3, size=normal_count),
        }
        labels_normal = np.zeros(normal_count) # 0 = normal

        # Outlier / Anomaly distributions
        anomaly_data = {
            "failed_login_count": rng.integers(5, 25, size=anomaly_count),
            "successful_login_count": rng.integers(1, 3, size=anomaly_count),
            "ratio_failed_to_successful": rng.uniform(2.5, 10.0, size=anomaly_count),
            "auth_failures_5min": rng.integers(5, 20, size=anomaly_count),
            "off_hours_login_indicator": rng.choice([0.0, 1.0], size=anomaly_count, p=[0.3, 0.7]),
            "unique_endpoints_used": rng.integers(2, 5, size=anomaly_count),
            "network_connection_count": rng.integers(50, 300, size=anomaly_count),
            "dns_or_url_alert_count": rng.integers(3, 12, size=anomaly_count),
            "suspicious_process_count": rng.integers(1, 6, size=anomaly_count),
            "suspicious_file_count": rng.integers(2, 8, size=anomaly_count),
            "edr_alert_count": rng.integers(2, 9, size=anomaly_count),
            "distinct_event_categories": rng.integers(4, 7, size=anomaly_count),
        }
        labels_anomaly = np.ones(anomaly_count) # 1 = anomaly

        df_normal = pd.DataFrame(normal_data)
        df_anomaly = pd.DataFrame(anomaly_data)

        X = pd.concat([df_normal, df_anomaly], ignore_index=True)
        y = pd.Series(np.concatenate([labels_normal, labels_anomaly]))

        # Shuffle deterministically
        indices = rng.permutation(sample_count)
        return X.iloc[indices].reset_index(drop=True), y.iloc[indices].reset_index(drop=True)

    @classmethod
    def train_model(
        cls,
        version_str: str = "1.0.0",
        contamination: float = 0.05,
        n_estimators: int = 150,
        random_seed: int = 42,
        dataset_name: str = "Research_Simulated_Baseline_v1"
    ) -> ModelVersion:
        """
        Trains IsolationForest, saves artifact, computes validation metrics, and persists ModelVersion.
        """
        X, y = cls.generate_baseline_research_dataset(sample_count=600, random_seed=random_seed)

        # Train/Test split: 80% train, 20% test
        split_idx = int(len(X) * 0.8)
        X_train, X_test = X.iloc[:split_idx], X.iloc[split_idx:]
        y_train, y_test = y.iloc[:split_idx], y.iloc[split_idx:]

        model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_seed,
            n_jobs=-1
        )
        model.fit(X_train)

        # Predict on test set
        # IsolationForest returns -1 for anomaly, 1 for inlier
        raw_preds = model.predict(X_test)
        binary_preds = np.where(raw_preds == -1, 1, 0)

        # Compute evaluation metrics
        prec = float(precision_score(y_test, binary_preds, zero_division=0))
        rec = float(recall_score(y_test, binary_preds, zero_division=0))
        f1 = float(f1_score(y_test, binary_preds, zero_division=0))
        cm = confusion_matrix(y_test, binary_preds).tolist()
        tn, fp, fn, tp = confusion_matrix(y_test, binary_preds).ravel()
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

        # Persist artifact
        artifacts_dir = getattr(settings, 'ML_MODELS_DIR', settings.BASE_DIR / 'ml_engine' / 'models' / 'artifacts')
        os.makedirs(artifacts_dir, exist_ok=True)
        filename = f"isolation_forest_v{version_str}.joblib"
        artifact_path = os.path.join(artifacts_dir, filename)
        joblib.dump(model, artifact_path)

        # Register in DB
        model_version, _ = ModelVersion.objects.update_or_create(
            version=version_str,
            defaults={
                'model_name': 'Isolation Forest Anomaly Detector',
                'algorithm': 'Isolation Forest (scikit-learn)',
                'feature_schema_version': FEATURE_SCHEMA_VERSION,
                'artifact_path': str(artifact_path),
                'training_dataset_reference': dataset_name,
                'sample_count': len(X_train),
                'parameters': {
                    'n_estimators': n_estimators,
                    'contamination': contamination,
                    'random_seed': random_seed
                },
                'is_active': True
            }
        )
        model_version.set_as_active()

        # Save evaluation record
        ModelEvaluation.objects.create(
            model_version=model_version,
            dataset_reference=f"{dataset_name}_TestSplit",
            precision=prec,
            recall=rec,
            f1_score=f1,
            false_positive_rate=fpr,
            confusion_matrix={'matrix': cm, 'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp)},
            anomaly_score_distribution={
                'test_sample_count': len(X_test),
                'anomaly_ratio_detected': float(np.mean(binary_preds))
            },
            notes="Evaluated against split test baseline with ground truth labels."
        )

        logger.info(f"Trained & Activated Model {version_str}: F1={f1:.3f}, Precision={prec:.3f}, Recall={rec:.3f}")
        return model_version

