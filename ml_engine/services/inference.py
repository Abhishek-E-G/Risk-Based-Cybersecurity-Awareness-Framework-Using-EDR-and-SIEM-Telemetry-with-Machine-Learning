import os
import joblib
import logging
from typing import Dict, Any, Optional, Tuple
import numpy as np
import pandas as pd
from django.conf import settings
from ml_engine.models import ModelVersion
from incidents.models import SecurityIncident
from .feature_extractor import FeatureExtractor, FEATURE_NAMES

logger = logging.getLogger(__name__)

class MLInferenceService:
    """
    Inference service for ML anomaly detection.
    Loads active model artifact, runs calibrated scoring, and returns structured result.
    """
    _cached_model = None
    _cached_version = None

    @classmethod
    def get_active_model(cls) -> Optional[Tuple[Any, ModelVersion]]:
        """Retrieves and caches the active ModelVersion and loaded joblib model."""
        active_version = ModelVersion.objects.filter(is_active=True).first()
        if not active_version:
            return None

        if cls._cached_model and cls._cached_version == active_version.version:
            return cls._cached_model, active_version

        artifact_path = active_version.artifact_path
        if not os.path.exists(artifact_path):
            logger.warning(f"Model artifact file not found at: {artifact_path}")
            return None

        try:
            model = joblib.load(artifact_path)
            cls._cached_model = model
            cls._cached_version = active_version.version
            return model, active_version
        except Exception as e:
            logger.error(f"Failed to load model artifact: {str(e)}")
            return None

    @classmethod
    def infer_for_features(cls, features: Dict[str, float]) -> Dict[str, Any]:
        """
        Executes anomaly detection on a 12-feature dictionary.
        Returns calibrated score [0, 100], binary prediction (1=anomaly, 0=normal),
        and model traceability metadata.
        """
        loaded = cls.get_active_model()
        if not loaded:
            return {
                'available': False,
                'reason': 'No active model version or model artifact found on filesystem.'
            }

        model, model_ver = loaded
        df = FeatureExtractor.to_dataframe([features])

        try:
            # IsolationForest decision_function: lower means more anomalous
            # Inliers yield positive values, outliers negative values
            decision = model.decision_function(df)[0]
            pred = model.predict(df)[0]  # -1 for anomaly, 1 for normal
            is_anomaly = bool(pred == -1)

            # Calibrated anomaly score [0.0 - 100.0]
            # When decision > 0.15 (strong inlier) -> score ~ 0-15
            # When decision ~ 0.0 (decision boundary) -> score ~ 50
            # When decision < -0.15 (strong anomaly) -> score ~ 85-100
            calibrated_score = 50.0 - (decision * 250.0)
            bounded_score = round(float(np.clip(calibrated_score, 0.0, 100.0)), 1)

            return {
                'available': True,
                'anomaly_score': bounded_score,
                'is_anomaly': is_anomaly,
                'raw_decision_value': round(float(decision), 4),
                'model_version': model_ver.version,
                'algorithm': model_ver.algorithm,
                'feature_schema': model_ver.feature_schema_version,
            }
        except Exception as e:
            logger.error(f"Inference computation error: {str(e)}")
            return {
                'available': False,
                'reason': f"Inference execution failed: {str(e)}"
            }

    @classmethod
    def infer_for_incident(cls, incident: SecurityIncident) -> Dict[str, Any]:
        """Convenience method to extract features from an incident and run inference."""
        features = FeatureExtractor.extract_from_incident(incident)
        return cls.infer_for_features(features)
