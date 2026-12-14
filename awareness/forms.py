from django import forms
from django.contrib.auth import get_user_model
from django.utils.text import slugify
from .models import AwarenessCategory, AwarenessContent, DifficultyLevel

User = get_user_model()


class AwarenessCategoryForm(forms.ModelForm):
    slug = forms.SlugField(
        required=False,
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Auto-generated if left blank'}),
        help_text="URL-friendly identifier (e.g., cloud-security). Leave blank to auto-generate."
    )

    class Meta:
        model = AwarenessCategory
        fields = ('name', 'slug', 'description', 'enabled')
        widgets = {
            'name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., Cloud Security Awareness'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
            'enabled': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }

    def clean_slug(self):
        slug = self.cleaned_data.get('slug')
        name = self.cleaned_data.get('name', '')
        return slug or slugify(name)


class AwarenessModuleCreateForm(forms.ModelForm):
    passing_score = forms.FloatField(
        initial=70.0,
        min_value=10.0,
        max_value=100.0,
        widget=forms.NumberInput(attrs={'class': 'form-control'}),
        label="Quiz Passing Score (%)"
    )

    class Meta:
        model = AwarenessContent
        fields = (
            'title', 'category', 'difficulty_level', 'estimated_duration',
            'summary', 'learning_objectives', 'content_body', 'recommended_actions', 'published'
        )
        widgets = {
            'title': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., Detecting USB & Social Engineering Threats'}),
            'category': forms.Select(attrs={'class': 'form-select'}),
            'difficulty_level': forms.Select(attrs={'class': 'form-select'}),
            'estimated_duration': forms.NumberInput(attrs={'class': 'form-control'}),
            'summary': forms.Textarea(attrs={'class': 'form-control', 'rows': 2}),
            'learning_objectives': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
            'content_body': forms.Textarea(attrs={'class': 'form-control', 'rows': 5}),
            'recommended_actions': forms.Textarea(attrs={'class': 'form-control', 'rows': 2}),
            'published': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }


class CustomQuestionForm(forms.Form):
    question_text = forms.CharField(
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 2, 'placeholder': 'Enter your custom question...'}),
        label="Question Text"
    )
    option_a = forms.CharField(widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Option A'}), label="Option A")
    option_b = forms.CharField(widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Option B'}), label="Option B")
    option_c = forms.CharField(widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Option C'}), label="Option C")
    option_d = forms.CharField(widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Option D'}), label="Option D")
    correct_option = forms.ChoiceField(
        choices=[('A', 'Option A'), ('B', 'Option B'), ('C', 'Option C'), ('D', 'Option D')],
        widget=forms.Select(attrs={'class': 'form-select'}),
        label="Correct Answer"
    )
    explanation = forms.CharField(
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 2, 'placeholder': 'Explanation shown after quiz submission...'}),
        label="Answer Explanation"
    )


class ProactiveAssignmentForm(forms.Form):
    user = forms.ModelChoiceField(
        queryset=User.objects.filter(is_active=True).order_by('username'),
        required=False,
        widget=forms.Select(attrs={'class': 'form-select'}),
        help_text="Select a specific user, or check 'Assign to all active users' below."
    )
    assign_to_all = forms.BooleanField(
        required=False,
        initial=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        label="Assign proactively to all active monitored users"
    )
    content = forms.ModelChoiceField(
        queryset=AwarenessContent.objects.filter(published=True).select_related('category').order_by('title'),
        widget=forms.Select(attrs={'class': 'form-select'}),
        label="Awareness Training Module"
    )
    assignment_reason = forms.CharField(
        initial="Proactive preventive cybersecurity awareness assigned by Security Administration.",
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        label="Assignment Reason / Guidance Note"
    )
    due_days = forms.IntegerField(
        initial=7,
        min_value=1,
        max_value=90,
        widget=forms.NumberInput(attrs={'class': 'form-control'}),
        label="Due in (Days)"
    )

    def clean(self):
        cleaned = super().clean()
        if not cleaned.get('assign_to_all') and not cleaned.get('user'):
            raise forms.ValidationError("Please select a target user or check 'Assign proactively to all active monitored users'.")
        return cleaned

