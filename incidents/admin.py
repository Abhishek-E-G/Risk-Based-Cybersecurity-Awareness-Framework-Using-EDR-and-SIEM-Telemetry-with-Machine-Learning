from django.contrib import admin
from .models import SecurityIncident, IncidentEvent

class IncidentEventInline(admin.TabularInline):
    model = IncidentEvent
    extra = 0
    readonly_fields = ('event', 'role_in_sequence', 'contribution_weight', 'created_at')

@admin.register(SecurityIncident)
class SecurityIncidentAdmin(admin.ModelAdmin):
    list_display = ('incident_key', 'title', 'severity', 'status', 'user', 'endpoint', 'risk_score', 'last_seen', 'is_simulated')
    list_filter = ('status', 'severity', 'is_simulated', 'correlation_rule')
    search_fields = ('incident_key', 'title', 'user__username', 'endpoint__hostname')
    inlines = [IncidentEventInline]

