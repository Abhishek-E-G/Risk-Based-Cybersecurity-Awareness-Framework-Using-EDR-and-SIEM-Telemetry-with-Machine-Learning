from django.urls import path
from . import views

app_name = 'awareness'

urlpatterns = [
    path('', views.awareness_dashboard_view, name='dashboard'),
    path('categories/', views.category_list_view, name='category_list'),
    path('categories/create/', views.category_create_view, name='category_create'),
    path('categories/<uuid:pk>/edit/', views.category_edit_view, name='category_edit'),
    path('categories/<uuid:pk>/delete/', views.category_delete_view, name='category_delete'),
    path('create/', views.create_awareness_module_view, name='create_module'),
    path('assign/', views.assign_awareness_view, name='assign'),
    path('content/<uuid:pk>/', views.content_detail_view, name='content_detail'),
    path('content/<uuid:pk>/edit/', views.edit_awareness_module_view, name='edit_module'),
    path('content/<uuid:pk>/delete/', views.delete_awareness_module_view, name='delete_module'),
    path('content/<uuid:pk>/add-question/', views.add_custom_question_view, name='add_question'),
]

