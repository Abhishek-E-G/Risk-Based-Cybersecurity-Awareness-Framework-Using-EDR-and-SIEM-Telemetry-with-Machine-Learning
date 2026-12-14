from datetime import timedelta
from django.test import TestCase, Client
from django.urls import reverse
from django.utils import timezone
from django.contrib.auth import get_user_model
from endpoints.models import Endpoint, EndpointStatus
from telemetry.models import SecurityEvent, EventType, EventCategory, EventSeverity
from correlation.models import CorrelationRuleConfig
from correlation.services.engine import CorrelationEngine
from incidents.models import SecurityIncident

User = get_user_model()

class CorrelationRulesTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='charlie_test', password='TestPassword123!')
        self.endpoint = Endpoint.objects.create(
            hostname='TEST-WS-CORR',
            agent_id='agent-corr-01',
            assigned_user=self.user,
            status=EndpointStatus.ACTIVE
        )

    def test_rule_a_repeated_failures(self):
        now = timezone.now()
        # Create 5 failed logins within 2 minutes
        for i in range(5):
            SecurityEvent.objects.create(
                source_event_id=f"rule_a_fail_{i}",
                source_type='SIMULATION',
                event_timestamp=now - timedelta(minutes=4) + timedelta(seconds=i * 20),
                username=self.user.username,
                endpoint=self.endpoint,
                event_type=EventType.AUTH_FAILURE,
                event_category=EventCategory.AUTHENTICATION,
                severity=EventSeverity.LOW,
                is_simulated=True
            )

        incidents = CorrelationEngine.run_correlation(time_window_minutes=60, is_simulated=True)
        rule_a_inc = [inc for inc in incidents if inc.correlation_rule == 'RULE_A_FAILED_AUTH']
        self.assertGreaterEqual(len(rule_a_inc), 1)
        self.assertEqual(rule_a_inc[0].user, self.user)

    def test_rule_d_download_then_process(self):
        now = timezone.now()
        # File creation event
        SecurityEvent.objects.create(
            source_event_id="rule_d_file_01",
            source_type='SIMULATION',
            event_timestamp=now - timedelta(minutes=5),
            username=self.user.username,
            endpoint=self.endpoint,
            event_type=EventType.FILE_CREATION,
            event_category=EventCategory.FILE_ACTIVITY,
            severity=EventSeverity.MEDIUM,
            file_path='C:\\Users\\charlie\\Downloads\\malicious_tool.exe',
            is_simulated=True
        )

        # Process creation event 2 minutes later
        SecurityEvent.objects.create(
            source_event_id="rule_d_proc_01",
            source_type='SIMULATION',
            event_timestamp=now - timedelta(minutes=3),
            username=self.user.username,
            endpoint=self.endpoint,
            event_type=EventType.PROCESS_CREATION,
            event_category=EventCategory.PROCESS_EXECUTION,
            severity=EventSeverity.HIGH,
            process_name='powershell.exe -ExecutionPolicy Bypass',
            is_simulated=True
        )

        incidents = CorrelationEngine.run_correlation(time_window_minutes=60, is_simulated=True)
        rule_d_inc = [inc for inc in incidents if inc.correlation_rule == 'RULE_D_PROCESS_AFTER_DOWNLOAD']
        self.assertGreaterEqual(len(rule_d_inc), 1)
        self.assertEqual(rule_d_inc[0].endpoint, self.endpoint)

    def test_correlation_rule_crud(self):
        client = Client()
        admin = User.objects.create_user(username='corr_admin', password='Password123!', role='SECURITY_ADMIN', is_staff=True)
        client.login(username='corr_admin', password='Password123!')

        # Create rule
        res_create = client.post(reverse('correlation:create_rule'), data={
            'rule_code': 'RULE_H_USB_EXEC',
            'name': 'USB Execution Alert',
            'description': 'Detects execution from removable media.',
            'time_window_minutes': 10,
            'threshold_count': 1,
            'default_severity': 'HIGH',
            'base_risk_contribution': 30.0,
            'enabled': True,
        })
        self.assertEqual(res_create.status_code, 302)
        rule = CorrelationRuleConfig.objects.filter(rule_code='RULE_H_USB_EXEC').first()
        self.assertIsNotNone(rule)

        # Edit rule
        res_edit = client.post(reverse('correlation:edit_rule', kwargs={'pk': rule.pk}), data={
            'rule_code': 'RULE_H_USB_EXEC',
            'name': 'Updated USB Execution Alert',
            'description': 'Updated description.',
            'time_window_minutes': 20,
            'threshold_count': 2,
            'default_severity': 'CRITICAL',
            'base_risk_contribution': 40.0,
            'enabled': True,
        })
        self.assertEqual(res_edit.status_code, 302)
        rule.refresh_from_db()
        self.assertEqual(rule.name, 'Updated USB Execution Alert')
        self.assertEqual(rule.time_window_minutes, 20)

        # Delete rule
        res_del = client.post(reverse('correlation:delete_rule', kwargs={'pk': rule.pk}))
        self.assertEqual(res_del.status_code, 302)
        self.assertFalse(CorrelationRuleConfig.objects.filter(pk=rule.pk).exists())


