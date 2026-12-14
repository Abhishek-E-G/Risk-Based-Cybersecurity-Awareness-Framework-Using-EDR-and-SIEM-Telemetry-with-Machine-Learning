from typing import List, Dict, Any
import numpy as np
import pandas as pd
from datetime import timedelta
from django.utils import timezone
from telemetry.models import SecurityEvent, EventType, EventCategory
from incidents.models import SecurityIncident

FEATURE_SCHEMA_VERSION = "v1_12features"
FEATURE_NAMES = [
    "failed_login_count",
    "successful_login_count",
    "ratio_failed_to_successful",
    "auth_failures_5min",
    "off_hours_login_indicator",
    "unique_endpoints_used",
    "network_connection_count",
    "dns_or_url_alert_count",
    "suspicious_process_count",
    "suspicious_file_count",
    "edr_alert_count",
    "distinct_event_categories"
]

class FeatureExtractor:
    """
    Extracts standardized 12-dimensional numerical feature vectors from telemetry events
    for Isolation Forest training and inference.
    """

    @classmethod
    def extract_from_events(cls, events: List[SecurityEvent]) -> Dict[str, float]:
        """Calculates the 12 behavioral features from a list of security events."""
        if not events:
            return {f: 0.0 for f in FEATURE_NAMES}

        failed_logins = [e for e in events if e.event_type == EventType.AUTH_FAILURE]
        success_logins = [e for e in events if e.event_type == EventType.AUTH_SUCCESS]

        failed_count = float(len(failed_logins))
        success_count = float(len(success_logins))
        ratio = failed_count / (success_count + 1.0)

        # auth_failures_5min burst
        burst_5m = 0.0
        if len(failed_logins) >= 2:
            sorted_fails = sorted(failed_logins, key=lambda x: x.event_timestamp)
            for i in range(len(sorted_fails)):
                count = sum(1 for j in range(i, len(sorted_fails))
                            if (sorted_fails[j].event_timestamp - sorted_fails[i].event_timestamp).total_seconds() <= 300)
                if count > burst_5m:
                    burst_5m = float(count)
        elif len(failed_logins) == 1:
            burst_5m = 1.0

        # off_hours_login_indicator
        off_hours = 0.0
        for e in success_logins:
            if 0 <= e.event_timestamp.hour <= 4:
                off_hours = 1.0
                break

        # unique_endpoints_used
        endpoints = {e.endpoint_id for e in events if e.endpoint_id is not None}
        unique_eps = float(max(len(endpoints), 1 if events else 0))

        # counts by category
        network_count = float(sum(1 for e in events if e.event_category == EventCategory.NETWORK_ACTIVITY))
        dns_url_count = float(sum(1 for e in events if e.event_category == EventCategory.WEB_BROWSING or e.url))
        proc_count = float(sum(1 for e in events if e.event_category == EventCategory.PROCESS_EXECUTION or e.process_name))
        file_count = float(sum(1 for e in events if e.event_category == EventCategory.FILE_ACTIVITY or e.file_path))
        edr_alert_count = float(sum(1 for e in events if e.severity in ('HIGH', 'CRITICAL')))

        # distinct categories
        distinct_cats = float(len({e.event_category for e in events if e.event_category != EventCategory.UNKNOWN}))

        return {
            "failed_login_count": failed_count,
            "successful_login_count": success_count,
            "ratio_failed_to_successful": round(ratio, 3),
            "auth_failures_5min": burst_5m,
            "off_hours_login_indicator": off_hours,
            "unique_endpoints_used": unique_eps,
            "network_connection_count": network_count,
            "dns_or_url_alert_count": dns_url_count,
            "suspicious_process_count": proc_count,
            "suspicious_file_count": file_count,
            "edr_alert_count": edr_alert_count,
            "distinct_event_categories": distinct_cats
        }

    @classmethod
    def extract_from_incident(cls, incident: SecurityIncident) -> Dict[str, float]:
        """Extracts features from the events linked to a SecurityIncident."""
        events = [ie.event for ie in incident.incident_events.select_related('event').all()]
        return cls.extract_from_events(events)

    @classmethod
    def to_numpy_vector(cls, feature_dict: Dict[str, float]) -> np.ndarray:
        """Converts feature dictionary to ordered 1D numpy array."""
        return np.array([feature_dict[col] for col in FEATURE_NAMES], dtype=np.float32)

    @classmethod
    def to_dataframe(cls, feature_dicts: List[Dict[str, float]]) -> pd.DataFrame:
        """Converts list of feature dicts to DataFrame with schema columns."""
        df = pd.DataFrame(feature_dicts)
        for col in FEATURE_NAMES:
            if col not in df.columns:
                df[col] = 0.0
        return df[FEATURE_NAMES]

