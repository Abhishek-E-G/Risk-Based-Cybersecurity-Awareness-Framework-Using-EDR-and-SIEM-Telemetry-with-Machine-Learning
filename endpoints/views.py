from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from accounts.permissions import security_staff_required, security_admin_required
from .models import Endpoint
from .forms import EndpointForm

@security_staff_required
def endpoint_list_view(request):
    status_filter = request.GET.get('status')
    endpoints = Endpoint.objects.select_related('assigned_user').all()
    if status_filter:
        endpoints = endpoints.filter(status=status_filter)
    endpoints = endpoints.order_by('hostname')
    return render(request, 'endpoints/endpoint_list.html', {
        'endpoints': endpoints,
        'status_filter': status_filter
    })


@security_staff_required
def endpoint_detail_view(request, pk):
    endpoint = get_object_or_404(Endpoint.objects.select_related('assigned_user'), pk=pk)
    # Get recent security events on this endpoint
    recent_events = endpoint.security_events.all().order_by('-event_timestamp')[:20]
    # Get incidents on this endpoint
    incidents = endpoint.incidents.all().order_by('-first_seen')[:10]
    # Get latest risk assessment
    latest_risk = endpoint.risk_assessments.order_by('-assessed_at').first()

    return render(request, 'endpoints/endpoint_detail.html', {
        'endpoint': endpoint,
        'recent_events': recent_events,
        'incidents': incidents,
        'latest_risk': latest_risk,
    })


@security_admin_required
def endpoint_create_view(request):
    if request.method == 'POST':
        form = EndpointForm(request.POST)
        if form.is_valid():
            endpoint = form.save()
            messages.success(request, f"Endpoint '{endpoint.hostname}' added successfully.")
            return redirect('endpoints:detail', pk=endpoint.pk)
    else:
        form = EndpointForm()
    return render(request, 'endpoints/endpoint_form.html', {'form': form, 'title': 'Register Monitored Endpoint'})


@security_admin_required
def endpoint_edit_view(request, pk):
    endpoint = get_object_or_404(Endpoint, pk=pk)
    if request.method == 'POST':
        form = EndpointForm(request.POST, instance=endpoint)
        if form.is_valid():
            form.save()
            messages.success(request, f"Endpoint '{endpoint.hostname}' updated.")
            return redirect('endpoints:detail', pk=endpoint.pk)
    else:
        form = EndpointForm(instance=endpoint)
    return render(request, 'endpoints/endpoint_form.html', {'form': form, 'title': f"Edit Endpoint: {endpoint.hostname}", 'endpoint': endpoint})

