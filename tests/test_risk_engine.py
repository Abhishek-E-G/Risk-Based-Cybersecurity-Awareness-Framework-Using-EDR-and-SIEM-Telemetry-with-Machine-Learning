from django.test import TestCase
from django.utils import timezone
from django.contrib.auth import get_user_model
from endpoints.models import Endpoint
from incidents.models import SecurityIncident, IncidentEvent
from telemetry.models import SecurityEvent, EventType, EventCategory, EventSeverity
from risk_engine.services.risk_calculator import RiskEngineService

User = get_user_model()

class RiskEngineTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='risk_test_user', password='TestPassword123!')
        self.endpoint = Endpoint.objects.create(
            hostname='HOST-RISK-01',
            agent_id='agent-risk-01',
            assigned_user=self.user
        )
        self.incident = SecurityIncident.objects.create(
            incident_key='INC-TEST-0001',
            title='Credential Stress & Web Access',
            description='Test incident for risk scoring',
            incident_type='TEST_RULE',
            severity='HIGH',
            user=self.user,
            endpoint=self.endpoint,
            correlation_rule='RULE_C_AUTH_PLUS_WEB',
            first_seen=timezone.now(),
            last_seen=timezone.now(),
            is_simulated=True
        )

    def test_explainable_risk_calculation(self):
        now = timezone.now()
        # Add 3 failed auth events
        for i in range(3):
            ev = SecurityEvent.objects.create(
                source_event_id=f"r_ev_fail_{i}",
                source_type='SIMULATION',
                event_timestamp=now,
                username=self.user.username,
                event_type=EventType.AUTH_FAILURE,
                event_category=EventCategory.AUTHENTICATION,
                severity=EventSeverity.LOW
            )
            IncidentEvent.objects.create(incident=self.incident, event=ev, role_in_sequence='FAILED_AUTH_SERIES')

        # Add 1 malicious URL event
        web_ev = SecurityEvent.objects.create(
            source_event_id="r_ev_web_01",
            source_type='SIMULATION',
            event_timestamp=now,
            username=self.user.username,
            event_type=EventType.URL_ACCESS,
            event_category=EventCategory.WEB_BROWSING,
            url='https://evil-harvest.example.test',
            severity=EventSeverity.HIGH
        )
        IncidentEvent.objects.create(incident=self.incident, event=web_ev, role_in_sequence='SUSPICIOUS_WEB_ACCESS')

        # Run risk assessment
        assessment = RiskEngineService.assess_incident_risk(self.incident)

        self.assertGreater(assessment.risk_score, 0.0)
        self.assertLessEqual(assessment.risk_score, 100.0)
        self.assertTrue(self.incident.risk_factors.exists())
        self.assertIn('pts', assessment.explanation)
        self.assertEqual(assessment.incident, self.incident)

