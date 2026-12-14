from django import forms
from .models import IntegrationConfiguration

class IntegrationConfigurationForm(forms.ModelForm):
    class Meta:
        model = IntegrationConfiguration
        fields = ('integration_type', 'display_name', 'endpoint_url', 'authentication_reference', 'verify_ssl', 'enabled')
        widgets = {
            'integration_type': forms.Select(attrs={'class': 'form-select'}),
            'display_name': forms.TextInput(attrs={'class': 'form-control'}),
            'endpoint_url': forms.URLInput(attrs={'class': 'form-control'}),
            'authentication_reference': forms.TextInput(attrs={'class': 'form-control'}),
            'verify_ssl': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
            'enabled': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }

