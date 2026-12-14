from django.contrib import admin
from .models import RiskFactor, RiskAssessment, BehavioralBaseline

@admin.register(RiskFactor)
class RiskFactorAdmin(admin.ModelAdmin):
    list_display = ('factor_code', 'factor_name', 'contribution', 'incident', 'created_at')
    search_fields = ('factor_code', 'factor_name')


@admin.register(RiskAssessment)
class RiskAssessmentAdmin(admin.ModelAdmin):
    list_display = ('user', 'endpoint', 'risk_score', 'risk_level', 'rule_score', 'ml_anomaly_score', 'assessment_method', 'assessed_at')
    list_filter = ('risk_level', 'assessment_method')
    search_fields = ('user__username', 'endpoint__hostname', 'explanation')


@admin.register(BehavioralBaseline)
class BehavioralBaselineAdmin(admin.ModelAdmin):
    list_display = ('subject_type', 'user', 'endpoint', 'feature_name', 'baseline_value', 'sample_count', 'updated_at')
    list_filter = ('subject_type',)

