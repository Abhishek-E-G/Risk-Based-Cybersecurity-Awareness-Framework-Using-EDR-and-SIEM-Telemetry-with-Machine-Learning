import os
import logging
import requests
from typing import Dict, Any, List, Optional
from datetime import datetime
from django.utils import timezone
from django.conf import settings

logger = logging.getLogger(__name__)

class WazuhClient:
    """
    Integration client for Wazuh Manager REST API and Wazuh Indexer.
    Adheres to least-privilege read-only requirements, timeout enforcement,
    and sanitized error reporting.
    """
    def __init__(self, config=None):
        self.config = config
        self.base_url = (config.endpoint_url if config and config.endpoint_url 
                         else os.environ.get('WAZUH_API_URL', 'https://127.0.0.1:55000')).rstrip('/')
        self.verify_ssl = config.verify_ssl if config else (os.environ.get('WAZUH_VERIFY_SSL', 'False').lower() in ('true', '1'))
        self.username = os.environ.get('WAZUH_API_USER', 'wazuh-wui')
        self.password = os.environ.get('WAZUH_API_PASSWORD', '')
        self.token: Optional[str] = None
        self.token_expiry: Optional[datetime] = None

    def _get_auth_headers(self) -> Dict[str, str]:
        """Obtains or reuses a JWT authentication token from Wazuh API."""
        if self.token:
            return {'Authorization': f'Bearer {self.token}', 'Content-Type': 'application/json'}

        auth_url = f"{self.base_url}/security/user/authenticate"
        try:
            # Wazuh API authenticates via basic auth on /security/user/authenticate
            response = requests.post(
                auth_url,
                auth=(self.username, self.password),
                headers={'Content-Type': 'application/json'},
                verify=self.verify_ssl,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                self.token = data.get('data', {}).get('token')
                return {'Authorization': f'Bearer {self.token}', 'Content-Type': 'application/json'}
            else:
                logger.warning("Wazuh authentication failed with status %s", response.status_code)
                raise ConnectionError(f"Wazuh authentication rejected (HTTP {response.status_code}).")
        except requests.RequestException as e:
            logger.warning("Wazuh authentication network error: %s", str(e))
            raise ConnectionError(f"Could not connect to Wazuh host: {type(e).__name__}")

    def test_connection(self) -> Dict[str, Any]:
        """
        Tests connectivity and API reachability to Wazuh Manager.
        Returns a clean dictionary indicating status and summary without secrets.
        """
        result = {
            'success': False,
            'status': 'ERROR',
            'message': '',
            'details': {}
        }
        try:
            headers = self._get_auth_headers()
            info_url = f"{self.base_url}/manager/info"
            response = requests.get(
                info_url,
                headers=headers,
                verify=self.verify_ssl,
                timeout=8
            )
            if response.status_code == 200:
                info_data = response.json().get('data', {})
                result['success'] = True
                result['status'] = 'CONNECTED'
                result['message'] = "Successfully connected to Wazuh Manager."
                result['details'] = {
                    'version': info_data.get('version', 'Unknown'),
                    'compilation_date': info_data.get('compilation_date', ''),
                    'type': info_data.get('type', 'Manager'),
                }
            else:
                result['message'] = f"Manager info check returned HTTP {response.status_code}"
                result['status'] = 'ERROR'
        except Exception as e:
            result['message'] = f"Connection failed: {str(e)}"
            result['status'] = 'DISCONNECTED'

        return result

    def fetch_alerts(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """
        Fetches alerts from Wazuh Manager API with time filters and pagination.
        Restricted to validated queries.
        """
        headers = self._get_auth_headers()
        params = {
            'limit': min(limit, 500),
            'offset': max(0, offset),
            'sort': '-timestamp'
        }
        if start_time:
            params['time_frame'] = int((timezone.now() - start_time).total_seconds())

        alerts_url = f"{self.base_url}/alerts"
        try:
            response = requests.get(
                alerts_url,
                headers=headers,
                params=params,
                verify=self.verify_ssl,
                timeout=15
            )
            if response.status_code == 200:
                data = response.json()
                items = data.get('data', {}).get('items', [])
                return items
            else:
                logger.error("Failed to fetch alerts: HTTP %s", response.status_code)
                return []
        except Exception as e:
            logger.error("Exception fetching Wazuh alerts: %s", str(e))
            return []

    def get_connection_status(self) -> str:
        """Returns the current connection status string."""
        res = self.test_connection()
        return res['status']

