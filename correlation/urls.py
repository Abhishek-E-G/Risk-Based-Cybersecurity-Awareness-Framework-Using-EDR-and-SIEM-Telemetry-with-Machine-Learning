from django.urls import path
from . import views

app_name = 'correlation'

urlpatterns = [
    path('rules/', views.rule_list_view, name='rules'),
    path('rules/new/', views.rule_create_view, name='create_rule'),
    path('rules/<uuid:pk>/edit/', views.rule_edit_view, name='edit_rule'),
    path('rules/<uuid:pk>/delete/', views.rule_delete_view, name='delete_rule'),
    path('rules/<uuid:pk>/toggle/', views.toggle_rule_view, name='toggle_rule'),
    path('trigger/', views.trigger_correlation_view, name='trigger'),
]

