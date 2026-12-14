import json
from django.test import TestCase, Client, override_settings
from django.urls import reverse
from django.contrib.auth import get_user_model
from telemetry.models import SecurityEvent, EventType, EventCategory, EventSeverity
from telemetry.services.adapters import TelemetryAdapterFactory, SysmonAdapter, WazuhAdapter
from incidents.models import SecurityIncident
from risk_engine.models import RiskAssessment
from scripts.sysmon_collector import parse_event_xml, SYSMON_CHANNEL, SECURITY_CHANNEL

User = get_user_model()


class SysmonAdapterAndAPITests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(username='student', password='Password123!')

    def test_sysmon_adapter_common_format(self):
        raw = {
            "source": "sysmon",
            "endpoint": "WINDOWS-PC",
            "event_type": "process_creation",
            "user": "CORP\\student",
            "process_name": "powershell.exe",
            "timestamp": "2026-11-26T20:00:00",
            "severity": "medium",
        }
        norm = TelemetryAdapterFactory.normalize(raw, is_simulated=False)
        self.assertEqual(norm['source_type'], 'SYSMON')
        self.assertEqual(norm['hostname'], 'WINDOWS-PC')
        self.assertEqual(norm['event_type'], EventType.PROCESS_CREATION)
        self.assertEqual(norm['event_category'], EventCategory.PROCESS_EXECUTION)
        self.assertEqual(norm['username'], 'student')
        self.assertEqual(norm['process_name'], 'powershell.exe')
        self.assertEqual(norm['severity'], EventSeverity.MEDIUM)
        self.assertFalse(norm['is_simulated'])

    def test_wazuh_adapter_through_factory(self):
        wazuh_raw = {
            "id": "wazuh_adapter_001",
            "timestamp": "2026-11-26T20:05:00Z",
            "rule": {"id": "60122", "level": 6, "groups": ["authentication_failed"]},
            "agent": {"id": "001", "name": "WINDOWS-PC"},
            "data": {"win": {"eventdata": {"targetUserName": "student"}}}
        }
        norm = TelemetryAdapterFactory.normalize(wazuh_raw, is_simulated=False)
        self.assertEqual(norm['source_type'], 'WAZUH_ALERT')
        self.assertEqual(norm['event_type'], EventType.AUTH_FAILURE)
        self.assertEqual(norm['username'], 'student')

    @override_settings(TELEMETRY_INGEST_TOKEN='test-secret-token-123')
    def test_ingest_api_requires_valid_token(self):
        url = reverse('telemetry:api_ingest')
        payload = {"source": "sysmon", "endpoint": "WINDOWS-PC", "event_type": "process_creation"}

        # Missing token -> 401
        res_no_token = self.client.post(url, data=json.dumps(payload), content_type='application/json')
        self.assertEqual(res_no_token.status_code, 401)

        # Wrong token -> 401
        res_bad_token = self.client.post(
            url,
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_X_TELEMETRY_TOKEN='wrong-token'
        )
        self.assertEqual(res_bad_token.status_code, 401)

    @override_settings(TELEMETRY_INGEST_TOKEN='test-secret-token-123')
    def test_ingest_api_batch_correlates_and_deduplicates(self):
        url = reverse('telemetry:api_ingest')
        from django.utils import timezone
        from datetime import timedelta
        now = timezone.now()

        events = []
        for i in range(5):
            events.append({
                "source": "windows_security",
                "source_event_id": f"winsec_test_{i}",
                "endpoint": "WINDOWS-PC",
                "event_type": "auth_failure",
                "user": "student",
                "timestamp": (now - timedelta(minutes=3) + timedelta(seconds=i * 10)).isoformat(),
                "severity": "low"
            })
        events.append({
            "source": "sysmon",
            "source_event_id": "sysmon_test_proc_1",
            "endpoint": "WINDOWS-PC",
            "event_type": "process_creation",
            "user": "student",
            "process_name": "powershell.exe",
            "timestamp": now.isoformat(),
            "severity": "medium"
        })

        # First POST -> ingests 6 events & triggers correlation
        res1 = self.client.post(
            url,
            data=json.dumps({"events": events, "correlate": True}),
            content_type='application/json',
            HTTP_X_TELEMETRY_TOKEN='test-secret-token-123'
        )
        self.assertEqual(res1.status_code, 201)
        data1 = res1.json()
        self.assertEqual(data1['ingested'], 6)
        self.assertEqual(data1['deduplicated'], 0)
        self.assertGreaterEqual(data1['incidents_triggered'], 1)
        self.assertEqual(SecurityEvent.objects.filter(is_simulated=False).count(), 6)
        self.assertTrue(SecurityIncident.objects.filter(user=self.user, is_simulated=False).exists())
        self.assertTrue(RiskAssessment.objects.filter(user=self.user).exists())

        # Second POST with identical events -> deduplicated
        res2 = self.client.post(
            url,
            data=json.dumps({"events": events, "correlate": True}),
            content_type='application/json',
            HTTP_X_TELEMETRY_TOKEN='test-secret-token-123'
        )
        self.assertEqual(res2.status_code, 200)
        data2 = res2.json()
        self.assertEqual(data2['ingested'], 0)
        self.assertEqual(data2['deduplicated'], 6)

    def test_collector_xml_parsing(self):
        sysmon_xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <EventID>1</EventID>
                <EventRecordID>1042</EventRecordID>
                <TimeCreated SystemTime="2026-11-26T20:00:00.0000000Z"/>
                <Computer>WINDOWS-PC</Computer>
            </System>
            <EventData>
                <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
                <Data Name="CommandLine">powershell.exe -NoProfile</Data>
                <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>
                <Data Name="User">WINDOWS-PC\\student</Data>
            </EventData>
        </Event>"""
        parsed_sysmon = parse_event_xml(sysmon_xml, SYSMON_CHANNEL)
        self.assertIsNotNone(parsed_sysmon)
        self.assertEqual(parsed_sysmon['source'], 'sysmon')
        self.assertEqual(parsed_sysmon['event_type'], 'process_creation')
        self.assertEqual(parsed_sysmon['severity'], 'medium')
        self.assertEqual(parsed_sysmon['endpoint'], 'WINDOWS-PC')

        sec_xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <EventID>4625</EventID>
                <EventRecordID>8821</EventRecordID>
                <TimeCreated SystemTime="2026-11-26T20:01:00.0000000Z"/>
                <Computer>WINDOWS-PC</Computer>
            </System>
            <EventData>
                <Data Name="TargetUserName">student</Data>
                <Data Name="IpAddress">192.168.1.50</Data>
            </EventData>
        </Event>"""
        parsed_sec = parse_event_xml(sec_xml, SECURITY_CHANNEL)
        self.assertIsNotNone(parsed_sec)
        self.assertEqual(parsed_sec['source'], 'windows_security')
        self.assertEqual(parsed_sec['event_type'], 'auth_failure')
        self.assertEqual(parsed_sec['user'], 'student')

