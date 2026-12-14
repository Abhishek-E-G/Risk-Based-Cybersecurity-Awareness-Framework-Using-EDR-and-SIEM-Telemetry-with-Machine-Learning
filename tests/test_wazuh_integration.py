from unittest.mock import patch, MagicMock
from django.test import TestCase
from integrations.models import IntegrationConfiguration, IntegrationType, ConnectionStatus
from integrations.services.wazuh_client import WazuhClient

class WazuhIntegrationTests(TestCase):
    def setUp(self):
        self.config = IntegrationConfiguration.objects.create(
            display_name='Test Wazuh Instance',
            integration_type=IntegrationType.WAZUH_API,
            endpoint_url='https://127.0.0.1:55000',
            authentication_reference='ENV_WAZUH_CREDENTIALS',
            verify_ssl=False
        )
        self.client = WazuhClient(config=self.config)

    @patch('requests.post')
    @patch('requests.get')
    def test_successful_connection(self, mock_get, mock_post):
        # Mock auth token response
        mock_auth_resp = MagicMock()
        mock_auth_resp.status_code = 200
        mock_auth_resp.json.return_value = {'data': {'token': 'fake_jwt_token_12345'}}
        mock_post.return_value = mock_auth_resp

        # Mock manager info response
        mock_info_resp = MagicMock()
        mock_info_resp.status_code = 200
        mock_info_resp.json.return_value = {'data': {'version': 'v4.7.2', 'type': 'Manager'}}
        mock_get.return_value = mock_info_resp

        res = self.client.test_connection()
        self.assertTrue(res['success'])
        self.assertEqual(res['status'], 'CONNECTED')
        self.assertEqual(res['details']['version'], 'v4.7.2')

    @patch('requests.post')
    def test_failed_connection(self, mock_post):
        # Mock auth failure
        mock_auth_resp = MagicMock()
        mock_auth_resp.status_code = 401
        mock_post.return_value = mock_auth_resp

        res = self.client.test_connection()
        self.assertFalse(res['success'])
        self.assertIn(res['status'], ['ERROR', 'DISCONNECTED'])

