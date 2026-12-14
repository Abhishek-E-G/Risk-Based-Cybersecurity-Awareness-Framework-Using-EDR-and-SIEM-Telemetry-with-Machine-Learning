from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.utils import timezone
from accounts.permissions import security_admin_required
from .models import IntegrationConfiguration, ConnectionStatus
from .forms import IntegrationConfigurationForm
from .services.wazuh_client import WazuhClient

@security_admin_required
def integration_list_view(request):
    configs = IntegrationConfiguration.objects.all().order_by('-created_at')
    return render(request, 'integrations/integration_list.html', {'configs': configs})


@security_admin_required
def integration_create_view(request):
    if request.method == 'POST':
        form = IntegrationConfigurationForm(request.POST)
        if form.is_valid():
            config = form.save()
            messages.success(request, f"Integration '{config.display_name}' created.")
            return redirect('integrations:list')
    else:
        form = IntegrationConfigurationForm()
    return render(request, 'integrations/integration_form.html', {'form': form, 'title': 'Add SIEM / EDR Integration'})


@security_admin_required
def integration_edit_view(request, pk):
    config = get_object_or_404(IntegrationConfiguration, pk=pk)
    if request.method == 'POST':
        form = IntegrationConfigurationForm(request.POST, instance=config)
        if form.is_valid():
            form.save()
            messages.success(request, f"Integration '{config.display_name}' updated.")
            return redirect('integrations:list')
    else:
        form = IntegrationConfigurationForm(instance=config)
    return render(request, 'integrations/integration_form.html', {'form': form, 'title': f"Edit {config.display_name}", 'config': config})


@security_admin_required
def test_connection_view(request, pk):
    config = get_object_or_404(IntegrationConfiguration, pk=pk)
    client = WazuhClient(config=config)
    test_result = client.test_connection()
    if test_result['success']:
        config.connection_status = ConnectionStatus.CONNECTED
        config.last_error_summary = ''
        config.save(update_fields=['connection_status', 'last_error_summary'])
        messages.success(request, f"Connection to {config.display_name} succeeded! {test_result['message']}")
    else:
        config.connection_status = ConnectionStatus.DISCONNECTED if test_result['status'] == 'DISCONNECTED' else ConnectionStatus.ERROR
        config.last_error_summary = test_result['message']
        config.save(update_fields=['connection_status', 'last_error_summary'])
        messages.error(request, f"Connection failed: {test_result['message']}")
    return redirect('integrations:list')

