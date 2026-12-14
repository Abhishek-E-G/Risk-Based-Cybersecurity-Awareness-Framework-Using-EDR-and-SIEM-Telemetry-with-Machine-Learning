from django.contrib import admin
from .models import ResearchExperiment

@admin.register(ResearchExperiment)
class ResearchExperimentAdmin(admin.ModelAdmin):
    list_display = ('experiment_name', 'scenario_or_dataset', 'data_source', 'dataset_size', 'hybrid_f1', 'created_at')
    list_filter = ('data_source',)
    search_fields = ('experiment_name', 'scenario_or_dataset')

