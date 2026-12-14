from django.urls import path
from . import views

app_name = 'integrations'

urlpatterns = [
    path('', views.integration_list_view, name='list'),
    path('new/', views.integration_create_view, name='create'),
    path('<uuid:pk>/edit/', views.integration_edit_view, name='edit'),
    path('<uuid:pk>/test/', views.test_connection_view, name='test_connection'),
]

