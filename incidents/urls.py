from django.urls import path
from . import views

app_name = 'incidents'

urlpatterns = [
    path('', views.incident_list_view, name='list'),
    path('<uuid:pk>/', views.incident_detail_view, name='detail'),
]

