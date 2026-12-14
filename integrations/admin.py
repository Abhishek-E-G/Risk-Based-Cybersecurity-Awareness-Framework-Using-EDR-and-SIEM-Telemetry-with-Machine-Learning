from django.contrib import admin
from .models import IntegrationConfiguration

@admin.register(IntegrationConfiguration)
class IntegrationConfigurationAdmin(admin.ModelAdmin):
    list_display = ('display_name', 'integration_type', 'endpoint_url', 'enabled', 'connection_status', 'last_successful_sync')
    list_filter = ('integration_type', 'enabled', 'connection_status')
    search_fields = ('display_name', 'endpoint_url')

