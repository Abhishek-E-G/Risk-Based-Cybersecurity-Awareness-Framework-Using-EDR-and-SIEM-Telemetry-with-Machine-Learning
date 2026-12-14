from django import forms
from .models import CorrelationRuleConfig

SEVERITY_CHOICES = [
    ('LOW', 'Low'),
    ('MEDIUM', 'Medium'),
    ('HIGH', 'High'),
    ('CRITICAL', 'Critical'),
]


class CorrelationRuleForm(forms.ModelForm):
    default_severity = forms.ChoiceField(
        choices=SEVERITY_CHOICES,
        widget=forms.Select(attrs={'class': 'form-select'})
    )

    class Meta:
        model = CorrelationRuleConfig
        fields = (
            'rule_code',
            'name',
            'description',
            'time_window_minutes',
            'threshold_count',
            'default_severity',
            'base_risk_contribution',
            'enabled',
        )
        widgets = {
            'rule_code': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., RULE_H_CUSTOM_ALERT'}),
            'name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Rule display name'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
            'time_window_minutes': forms.NumberInput(attrs={'class': 'form-control', 'min': 1}),
            'threshold_count': forms.NumberInput(attrs={'class': 'form-control', 'min': 1}),
            'base_risk_contribution': forms.NumberInput(attrs={'class': 'form-control', 'step': '0.5', 'min': 0, 'max': 100}),
            'enabled': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }
