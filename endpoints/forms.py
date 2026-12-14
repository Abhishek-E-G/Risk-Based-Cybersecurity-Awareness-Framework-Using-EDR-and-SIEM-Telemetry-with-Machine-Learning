from django import forms
from .models import Endpoint, TelemetrySource

class EndpointForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['telemetry_source'].choices = [
            (TelemetrySource.WAZUH_AGENT, TelemetrySource.WAZUH_AGENT.label),
            (TelemetrySource.SYSMON, TelemetrySource.SYSMON.label),
        ]

    class Meta:
        model = Endpoint
        fields = ('hostname', 'agent_id', 'operating_system', 'ip_address', 'assigned_user', 'status', 'telemetry_source')
        widgets = {
            'hostname': forms.TextInput(attrs={'class': 'form-control'}),
            'agent_id': forms.TextInput(attrs={'class': 'form-control'}),
            'operating_system': forms.TextInput(attrs={'class': 'form-control'}),
            'ip_address': forms.TextInput(attrs={'class': 'form-control'}),
            'assigned_user': forms.Select(attrs={'class': 'form-select'}),
            'status': forms.Select(attrs={'class': 'form-select'}),
            'telemetry_source': forms.Select(attrs={'class': 'form-select'}),
        }
