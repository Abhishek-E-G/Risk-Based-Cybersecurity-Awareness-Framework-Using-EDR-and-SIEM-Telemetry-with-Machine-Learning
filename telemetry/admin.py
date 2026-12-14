from django.contrib import admin
from .models import SecurityEvent, SimulationRun

@admin.register(SecurityEvent)
class SecurityEventAdmin(admin.ModelAdmin):
    list_display = ('event_type', 'username', 'endpoint', 'event_category', 'severity', 'is_simulated', 'event_timestamp')
    list_filter = ('event_category', 'severity', 'is_simulated', 'source_type')
    search_fields = ('username', 'process_name', 'url', 'source_event_id')


@admin.register(SimulationRun)
class SimulationRunAdmin(admin.ModelAdmin):
    list_display = ('scenario_name', 'status', 'generated_event_count', 'started_at', 'completed_at')
    list_filter = ('status',)

