from django.urls import path
from . import views

app_name = 'risk_engine'

urlpatterns = [
    path('', views.risk_dashboard_view, name='dashboard'),
    path('assessments/<uuid:pk>/', views.assessment_detail_view, name='detail'),
]

