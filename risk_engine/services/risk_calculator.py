import logging
from typing import Dict, Any, List, Optional
from django.utils import timezone
from incidents.models import SecurityIncident, IncidentEvent
from telemetry.models import SecurityEvent, EventType, EventCategory
from risk_engine.models import RiskFactor, RiskAssessment, RiskLevel, AssessmentMethod

logger = logging.getLogger(__name__)

class RiskEngineService:
    """
    Computes explainable risk scores for security incidents, combining
    discrete rule-based factors with optional ML anomaly inference signals.
    """

    # Configurable base weights
    WEIGHT_FAILED_AUTH = 10.0
    WEIGHT_SUCCESS_AFTER_FAILS = 15.0
    WEIGHT_SUSPICIOUS_URL = 20.0
    WEIGHT_MALICIOUS_URL_CONFIRMED = 30.0
    WEIGHT_SUSPICIOUS_DOWNLOAD = 15.0
    WEIGHT_SUSPICIOUS_PROCESS = 20.0
    WEIGHT_CONFIRMED_MALWARE = 35.0
    WEIGHT_UNUSUAL_CONTEXT = 5.0
    WEIGHT_REPEATED_INCIDENTS = 20.0

    # Hybrid weights
    ALPHA_RULE = 0.65
    BETA_ML = 0.35

    @classmethod
    def assess_incident_risk(cls, incident: SecurityIncident) -> RiskAssessment:
        """
        Assesses the risk of a SecurityIncident, produces RiskFactors,
        queries ML Engine if active, computes hybrid score, and stores RiskAssessment.
        """
        # Clear existing factors for re-assessment idempotency
        incident.risk_factors.all().delete()

        raw_points = 0.0
        factors = []
        explanations = []

        incident_events = [ie.event for ie in incident.incident_events.select_related('event').all()]
        roles = {ie.event_id: ie.role_in_sequence for ie in incident.incident_events.all()}

        # 1. Evaluate Authentication Failures
        fail_events = [e for e in incident_events if e.event_type == EventType.AUTH_FAILURE]
        if fail_events:
            fail_pts = min(cls.WEIGHT_FAILED_AUTH + (len(fail_events) - 1) * 2.0, 25.0)
            raw_points += fail_pts
            factor = RiskFactor.objects.create(
                incident=incident,
                event=fail_events[0],
                factor_code='FAILED_AUTH_SEQUENCE',
                factor_name='Authentication Failure Burst',
                description=f"Observed {len(fail_events)} credential authentication failures in sequence.",
                contribution=fail_pts,
                evidence_reference=f"{len(fail_events)} failure logs"
            )
            factors.append(factor)
            explanations.append(f"+{fail_pts:.1f} pts: {len(fail_events)} failed login attempts.")

        # 2. Evaluate Success after Failures
        if any('SUCCESS' in roles.get(e.id, '') or e.event_type == EventType.AUTH_SUCCESS for e in incident_events):
            if fail_events:
                raw_points += cls.WEIGHT_SUCCESS_AFTER_FAILS
                factor = RiskFactor.objects.create(
                    incident=incident,
                    factor_code='AUTH_SUCCESS_AFTER_FAILS',
                    factor_name='Successful Login After Credential Failures',
                    description='Legitimate or unauthorized session established immediately following credential stress.',
                    contribution=cls.WEIGHT_SUCCESS_AFTER_FAILS,
                    evidence_reference='Authentication success transition'
                )
                factors.append(factor)
                explanations.append(f"+{cls.WEIGHT_SUCCESS_AFTER_FAILS:.1f} pts: Successful login after failures.")

        # 3. Evaluate Web / URL access
        web_events = [e for e in incident_events if e.event_category == EventCategory.WEB_BROWSING or e.url]
        for w in web_events:
            url_str = w.url or ''
            is_confirmed = 'malicious' in url_str.lower() or 'evil' in url_str.lower()
            pts = cls.WEIGHT_MALICIOUS_URL_CONFIRMED if is_confirmed else cls.WEIGHT_SUSPICIOUS_URL
            raw_points += pts
            factor = RiskFactor.objects.create(
                incident=incident,
                event=w,
                factor_code='MALICIOUS_URL_CONFIRMED' if is_confirmed else 'SUSPICIOUS_URL_ACCESS',
                factor_name='Malicious URL Destination' if is_confirmed else 'Suspicious Web Query',
                description=f"Destination endpoint visited '{url_str}'. Evidence quality: {w.normalized_data.get('evidence_level', 'OBSERVED')}.",
                contribution=pts,
                evidence_reference=url_str
            )
            factors.append(factor)
            explanations.append(f"+{pts:.1f} pts: Visited flagged domain '{url_str}'.")
            break

        # 4. Evaluate Download & Process Execution
        file_events = [e for e in incident_events if e.event_type == EventType.FILE_CREATION]
        if file_events:
            raw_points += cls.WEIGHT_SUSPICIOUS_DOWNLOAD
            factor = RiskFactor.objects.create(
                incident=incident,
                event=file_events[0],
                factor_code='SUSPICIOUS_FILE_DOWNLOAD',
                factor_name='Unusual File Download / Creation',
                description=f"File '{file_events[0].file_path or 'payload'}' dropped into user workspace.",
                contribution=cls.WEIGHT_SUSPICIOUS_DOWNLOAD,
                evidence_reference=file_events[0].file_path or ''
            )
            factors.append(factor)
            explanations.append(f"+{cls.WEIGHT_SUSPICIOUS_DOWNLOAD:.1f} pts: Dropped file '{file_events[0].file_path or 'item'}'.")

        proc_events = [e for e in incident_events if e.event_type == EventType.PROCESS_CREATION or e.process_name]
        if proc_events:
            raw_points += cls.WEIGHT_SUSPICIOUS_PROCESS
            factor = RiskFactor.objects.create(
                incident=incident,
                event=proc_events[0],
                factor_code='SUSPICIOUS_PROCESS_EXECUTION',
                factor_name='Suspicious Child Process Execution',
                description=f"Process '{proc_events[0].process_name or 'cmd.exe'}' initiated.",
                contribution=cls.WEIGHT_SUSPICIOUS_PROCESS,
                evidence_reference=proc_events[0].process_name or ''
            )
            factors.append(factor)
            explanations.append(f"+{cls.WEIGHT_SUSPICIOUS_PROCESS:.1f} pts: Spawned process '{proc_events[0].process_name or 'item'}'.")

        # 5. Evaluate Correlation Rule Bonus
        if incident.correlation_rule == 'RULE_G_REPEATED_RISKY_BEHAVIOR':
            raw_points += cls.WEIGHT_REPEATED_INCIDENTS
            factor = RiskFactor.objects.create(
                incident=incident,
                factor_code='REPEATED_SECURITY_INCIDENTS',
                factor_name='Chronic Security Behavioral Deviations',
                description='Account has triggered multiple previous high-risk alerts within rolling observation window.',
                contribution=cls.WEIGHT_REPEATED_INCIDENTS,
                evidence_reference='Multi-incident profile history'
            )
            factors.append(factor)
            explanations.append(f"+{cls.WEIGHT_REPEATED_INCIDENTS:.1f} pts: Repeated risky profile behavior.")

        if incident.correlation_rule == 'RULE_F_UNUSUAL_LOGIN_CONTEXT':
            raw_points += cls.WEIGHT_UNUSUAL_CONTEXT
            factor = RiskFactor.objects.create(
                incident=incident,
                factor_code='UNUSUAL_LOGIN_CONTEXT',
                factor_name='Off-Hours / Contextual Deviation',
                description='Activity logged outside established user working baseline.',
                contribution=cls.WEIGHT_UNUSUAL_CONTEXT,
                evidence_reference='Temporal deviation'
            )
            factors.append(factor)
            explanations.append(f"+{cls.WEIGHT_UNUSUAL_CONTEXT:.1f} pts: Off-hours authentication context.")

        # Capped bounded rule score [0, 100]
        rule_score = min(max(raw_points, 0.0), 100.0)

        # 6. ML Inference Check
        ml_score = None
        model_ver = None
        method = AssessmentMethod.RULE_ONLY
        try:
            from ml_engine.services.inference import MLInferenceService
            inference_res = MLInferenceService.infer_for_incident(incident)
            if inference_res and inference_res.get('available'):
                ml_score = inference_res.get('anomaly_score')
                model_ver = inference_res.get('model_version')
                method = AssessmentMethod.HYBRID
        except Exception as e:
            logger.info("ML inference unavailable or skipped: %s", str(e))

        # 7. Compute Hybrid Score
        if method == AssessmentMethod.HYBRID and ml_score is not None:
            final_risk_score = (cls.ALPHA_RULE * rule_score) + (cls.BETA_ML * ml_score)
            explanations.append(f"ML Model ({model_ver}) produced anomaly score: {ml_score:.1f}/100. Combined using alpha={cls.ALPHA_RULE}, beta={cls.BETA_ML}.")
        else:
            final_risk_score = rule_score
            explanations.append("Evaluation executed in Rule-Based Only mode (No active ML model loaded).")

        final_risk_score = round(min(max(final_risk_score, 0.0), 100.0), 1)

        # Determine Risk Band
        if final_risk_score >= 75.0:
            level = RiskLevel.CRITICAL
        elif final_risk_score >= 50.0:
            level = RiskLevel.HIGH
        elif final_risk_score >= 25.0:
            level = RiskLevel.MEDIUM
        else:
            level = RiskLevel.LOW

        explanation_text = " ".join(explanations)

        # Update Incident
        incident.risk_score = final_risk_score
        incident.rule_score = round(rule_score, 1)
        incident.ml_anomaly_score = round(ml_score, 1) if ml_score is not None else None
        if level in (RiskLevel.CRITICAL, RiskLevel.HIGH) and incident.severity not in ('CRITICAL', 'HIGH'):
            incident.severity = 'HIGH' if level == RiskLevel.HIGH else 'CRITICAL'
        incident.save(update_fields=['risk_score', 'rule_score', 'ml_anomaly_score', 'severity'])

        # Create Historical RiskAssessment record
        assessment = RiskAssessment.objects.create(
            user=incident.user,
            endpoint=incident.endpoint,
            incident=incident,
            risk_score=final_risk_score,
            risk_level=level,
            rule_score=round(rule_score, 1),
            ml_anomaly_score=round(ml_score, 1) if ml_score is not None else None,
            model_version=model_ver,
            assessment_method=method,
            confidence_or_quality_metadata={'factor_count': len(factors), 'event_count': len(incident_events)},
            explanation=explanation_text
        )

        return assessment

