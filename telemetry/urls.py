from django.urls import path
from . import views, api_views

app_name = 'telemetry'

urlpatterns = [
    path('', views.event_list_view, name='list'),
    path('api/ingest/', api_views.ingest_telemetry_api, name='api_ingest'),
    path('api/status/', api_views.telemetry_mode_status_api, name='api_status'),
    path('<uuid:pk>/', views.event_detail_view, name='detail'),
]

