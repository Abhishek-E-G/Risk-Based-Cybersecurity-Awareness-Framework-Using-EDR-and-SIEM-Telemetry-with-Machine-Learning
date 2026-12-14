from django.urls import path
from . import views

app_name = 'endpoints'

urlpatterns = [
    path('', views.endpoint_list_view, name='list'),
    path('new/', views.endpoint_create_view, name='create'),
    path('<uuid:pk>/', views.endpoint_detail_view, name='detail'),
    path('<uuid:pk>/edit/', views.endpoint_edit_view, name='edit'),
]

