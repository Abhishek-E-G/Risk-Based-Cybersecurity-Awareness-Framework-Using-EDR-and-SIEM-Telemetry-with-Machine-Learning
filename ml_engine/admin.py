from django.contrib import admin
from .models import ModelVersion, ModelEvaluation

@admin.register(ModelVersion)
class ModelVersionAdmin(admin.ModelAdmin):
    list_display = ('version', 'model_name', 'algorithm', 'is_active', 'sample_count', 'created_at')
    list_filter = ('is_active', 'algorithm')
    search_fields = ('version', 'model_name')


@admin.register(ModelEvaluation)
class ModelEvaluationAdmin(admin.ModelAdmin):
    list_display = ('model_version', 'dataset_reference', 'precision', 'recall', 'f1_score', 'false_positive_rate', 'evaluation_date')
    list_filter = ('model_version',)

