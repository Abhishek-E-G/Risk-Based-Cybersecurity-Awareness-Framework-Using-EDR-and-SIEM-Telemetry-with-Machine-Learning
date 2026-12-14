from django import forms
from .models import SecurityIncident, IncidentStatus, IncidentSeverity

class IncidentUpdateForm(forms.ModelForm):
    class Meta:
        model = SecurityIncident
        fields = ('status', 'severity', 'assigned_analyst', 'investigation_notes', 'resolution_summary')
        widgets = {
            'status': forms.Select(attrs={'class': 'form-select'}),
            'severity': forms.Select(attrs={'class': 'form-select'}),
            'assigned_analyst': forms.Select(attrs={'class': 'form-select'}),
            'investigation_notes': forms.Textarea(attrs={'class': 'form-control', 'rows': 4}),
            'resolution_summary': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        }

