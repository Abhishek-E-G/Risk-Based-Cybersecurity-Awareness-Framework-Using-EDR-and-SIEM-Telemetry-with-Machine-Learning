from django.urls import path
from . import views

app_name = 'analytics'

urlpatterns = [
    path('', views.dashboard_router_view, name='dashboard'),
    path('admin-dashboard/', views.admin_dashboard_view, name='admin_dashboard'),
    path('analyst-dashboard/', views.analyst_dashboard_view, name='analyst_dashboard'),
    path('research/', views.research_analytics_view, name='research'),
    path('export/events/', views.export_events_view, name='export_events'),
    path('export/incidents/', views.export_incidents_view, name='export_incidents'),
    path('export/risk/', views.export_risk_view, name='export_risk'),
    path('export/awareness/', views.export_awareness_view, name='export_awareness'),
]

