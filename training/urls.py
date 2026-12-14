from django.urls import path
from . import views

app_name = 'training'

urlpatterns = [
    path('quiz/<uuid:pk>/take/', views.quiz_take_view, name='quiz_take'),
    path('attempt/<uuid:pk>/result/', views.quiz_result_view, name='quiz_result'),
]

