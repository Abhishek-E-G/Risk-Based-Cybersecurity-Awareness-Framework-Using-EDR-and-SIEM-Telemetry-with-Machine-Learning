from django.contrib import admin
from .models import AwarenessCategory, AwarenessContent, AwarenessAssignment

@admin.register(AwarenessCategory)
class AwarenessCategoryAdmin(admin.ModelAdmin):
    list_display = ('name', 'slug', 'enabled')
    prepopulated_fields = {'slug': ('name',)}


@admin.register(AwarenessContent)
class AwarenessContentAdmin(admin.ModelAdmin):
    list_display = ('title', 'category', 'difficulty_level', 'estimated_duration', 'published')
    list_filter = ('category', 'difficulty_level', 'published')
    search_fields = ('title', 'summary')


@admin.register(AwarenessAssignment)
class AwarenessAssignmentAdmin(admin.ModelAdmin):
    list_display = ('user', 'content', 'status', 'triggering_incident', 'assigned_at', 'completed_at')
    list_filter = ('status', 'assigned_at')
    search_fields = ('user__username', 'content__title')

