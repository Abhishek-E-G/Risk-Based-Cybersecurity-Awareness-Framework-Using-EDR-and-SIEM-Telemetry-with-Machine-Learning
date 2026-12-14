from django.contrib import admin
from .models import CorrelationRuleConfig

@admin.register(CorrelationRuleConfig)
class CorrelationRuleConfigAdmin(admin.ModelAdmin):
    list_display = ('rule_code', 'name', 'enabled', 'time_window_minutes', 'threshold_count', 'default_severity', 'base_risk_contribution')
    list_filter = ('enabled', 'default_severity')
    search_fields = ('rule_code', 'name')

