from django.contrib import admin
from .models import Endpoint

@admin.register(Endpoint)
class EndpointAdmin(admin.ModelAdmin):
    list_display = ('hostname', 'agent_id', 'operating_system', 'ip_address', 'assigned_user', 'status', 'last_seen')
    list_filter = ('status', 'telemetry_source', 'operating_system')
    search_fields = ('hostname', 'agent_id', 'ip_address')

