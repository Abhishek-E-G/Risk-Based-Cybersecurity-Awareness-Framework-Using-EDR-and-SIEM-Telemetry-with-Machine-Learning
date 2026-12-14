from django.test import TestCase
from django.utils import timezone
from telemetry.services.normalizer import EventNormalizer
from telemetry.services.ingestion import IngestionService
from telemetry.models import SecurityEvent, EventType, EventCategory

class NormalizationAndDeduplicationTests(TestCase):
    def test_wazuh_alert_normalization(self):
        sample_wazuh = {
            'id': '1698547200.123456',
            'timestamp': '2026-10-29T10:15:30Z',
            'rule': {
                'id': '60122',
                'level': 6,
                'description': 'Logon Failure - Unknown user name or bad password',
                'groups': ['windows', 'authentication_failed']
            },
            'agent': {
                'id': '001',
                'name': 'WIN-SRV-01'
            },
            'data': {
                'win': {
                    'eventdata': {
                        'targetUserName': 'corp_domain\\jdoe',
                        'ipAddress': '192.168.1.100'
                    }
                }
            }
        }

        norm = EventNormalizer.normalize_wazuh_alert(sample_wazuh)
        self.assertEqual(norm['source_event_id'], '1698547200.123456')
        self.assertEqual(norm['source_type'], 'WAZUH_ALERT')
        self.assertEqual(norm['event_type'], EventType.AUTH_FAILURE)
        self.assertEqual(norm['event_category'], EventCategory.AUTHENTICATION)
        self.assertEqual(norm['username'], 'jdoe')
        self.assertEqual(norm['hostname'], 'WIN-SRV-01')
        self.assertEqual(norm['severity'], 'MEDIUM')

    def test_deduplication(self):
        event_dict = {
            'source_event_id': 'evt_dedup_unique_001',
            'source_type': 'SIMULATION',
            'event_timestamp': timezone.now(),
            'username': 'bob',
            'event_type': EventType.AUTH_SUCCESS,
            'severity': 'INFO',
            'agent_id': 'agent-dedup-01',
            'hostname': 'HOST-DEDUP-01'
        }

        # First ingestion -> created
        ev1, created1 = IngestionService.ingest_event(event_dict)
        self.assertTrue(created1)
        self.assertIsNotNone(ev1)

        # Second ingestion with same source_type and source_event_id -> deduplicated
        ev2, created2 = IngestionService.ingest_event(event_dict)
        self.assertFalse(created2)
        self.assertEqual(ev1.id, ev2.id)

        # Database contains exactly 1 instance
        count = SecurityEvent.objects.filter(source_type='SIMULATION', source_event_id='evt_dedup_unique_001').count()
        self.assertEqual(count, 1)

