from django.contrib import admin
from django.urls import path, include
from django.shortcuts import redirect

def home_redirect(request):
    if request.user.is_authenticated:
        return redirect('analytics:dashboard')
    return redirect('accounts:login')

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', home_redirect, name='home'),
    path('accounts/', include('accounts.urls', namespace='accounts')),
    path('endpoints/', include('endpoints.urls', namespace='endpoints')),
    path('integrations/', include('integrations.urls', namespace='integrations')),
    path('telemetry/', include('telemetry.urls', namespace='telemetry')),
    path('correlation/', include('correlation.urls', namespace='correlation')),
    path('incidents/', include('incidents.urls', namespace='incidents')),
    path('risk/', include('risk_engine.urls', namespace='risk_engine')),
    path('ml/', include('ml_engine.urls', namespace='ml_engine')),
    path('awareness/', include('awareness.urls', namespace='awareness')),
    path('training/', include('training.urls', namespace='training')),
    path('analytics/', include('analytics.urls', namespace='analytics')),
    path('audit/', include('audit.urls', namespace='audit')),
]

