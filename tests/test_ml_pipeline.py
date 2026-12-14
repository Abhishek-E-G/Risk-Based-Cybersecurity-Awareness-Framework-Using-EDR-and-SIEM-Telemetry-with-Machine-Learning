import os
from django.test import TestCase
from ml_engine.services.training_pipeline import MLTrainingPipeline
from ml_engine.services.inference import MLInferenceService
from ml_engine.services.feature_extractor import FeatureExtractor, FEATURE_NAMES
from ml_engine.models import ModelVersion

class MLPipelineTests(TestCase):
    def test_feature_extractor_schema(self):
        # Empty events returns default zero vector with exactly 12 keys
        feats = FeatureExtractor.extract_from_events([])
        self.assertEqual(len(feats), 12)
        for col in FEATURE_NAMES:
            self.assertIn(col, feats)

        vec = FeatureExtractor.to_numpy_vector(feats)
        self.assertEqual(vec.shape, (12,))

    def test_training_and_inference(self):
        # Train model v9.9.9
        model_version = MLTrainingPipeline.train_model(
            version_str="9.9.9",
            contamination=0.05,
            n_estimators=50,
            random_seed=42
        )
        self.assertEqual(model_version.version, "9.9.9")
        self.assertTrue(os.path.exists(model_version.artifact_path))
        self.assertTrue(model_version.is_active)

        # Run inference on normal features
        normal_feats = {f: 0.0 for f in FEATURE_NAMES}
        normal_feats['successful_login_count'] = 5.0
        normal_feats['network_connection_count'] = 20.0

        res = MLInferenceService.infer_for_features(normal_feats)
        self.assertTrue(res['available'])
        self.assertIn('anomaly_score', res)
        self.assertGreaterEqual(res['anomaly_score'], 0.0)
        self.assertLessEqual(res['anomaly_score'], 100.0)
        self.assertEqual(res['model_version'], "9.9.9")

        # Run inference on anomalous features
        anom_feats = {f: 0.0 for f in FEATURE_NAMES}
        anom_feats['failed_login_count'] = 25.0
        anom_feats['auth_failures_5min'] = 20.0
        anom_feats['suspicious_process_count'] = 5.0
        anom_feats['edr_alert_count'] = 8.0

        anom_res = MLInferenceService.infer_for_features(anom_feats)
        self.assertTrue(anom_res['available'])
        # Anomalous vector yields higher anomaly score than normal vector
        self.assertGreater(anom_res['anomaly_score'], res['anomaly_score'])

