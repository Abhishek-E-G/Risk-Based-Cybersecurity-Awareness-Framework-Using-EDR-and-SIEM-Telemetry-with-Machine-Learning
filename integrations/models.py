import uuid
from django.db import models

class IntegrationType(models.TextChoices):
    WAZUH_API = 'WAZUH_API', 'Wazuh Manager REST API'
    WAZUH_INDEXER = 'WAZUH_INDEXER', 'Wazuh Indexer / OpenSearch'
    SYSMON_FORWARDER = 'SYSMON_FORWARDER', 'Sysmon Event Forwarder'


class ConnectionStatus(models.TextChoices):
    UNTESTED = 'UNTESTED', 'Untested'
    CONNECTED = 'CONNECTED', 'Connected'
    DISCONNECTED = 'DISCONNECTED', 'Disconnected'
    ERROR = 'ERROR', 'Error'


class IntegrationConfiguration(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    integration_type = models.CharField(
        max_length=40,
        choices=IntegrationType.choices,
        default=IntegrationType.WAZUH_API
    )
    display_name = models.CharField(max_length=150)
    endpoint_url = models.URLField(
        help_text="Base URL of Wazuh Manager API (e.g., https://127.0.0.1:55000) or Indexer"
    )
    authentication_reference = models.CharField(
        max_length=120,
        default='ENV_WAZUH_CREDENTIALS',
        help_text="Reference identifier to credentials in environment variables (never plaintext secrets)"
    )
    verify_ssl = models.BooleanField(
        default=False,
        help_text="Whether to verify SSL certificates (set to False for self-signed lab certificates)"
    )
    enabled = models.BooleanField(default=True)
    connection_status = models.CharField(
        max_length=32,
        choices=ConnectionStatus.choices,
        default=ConnectionStatus.UNTESTED
    )
    last_successful_sync = models.DateTimeField(null=True, blank=True)
    last_error_summary = models.TextField(blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['display_name']
        verbose_name = 'Integration Configuration'
        verbose_name_plural = 'Integration Configurations'

    def __str__(self):
        return f"{self.display_name} [{self.get_connection_status_display()}]"

