from django.urls import path
from . import views

app_name = 'ml_engine'

urlpatterns = [
    path('', views.ml_dashboard_view, name='dashboard'),
    path('train/', views.train_model_view, name='train'),
    path('activate/<uuid:pk>/', views.activate_model_view, name='activate'),
]

