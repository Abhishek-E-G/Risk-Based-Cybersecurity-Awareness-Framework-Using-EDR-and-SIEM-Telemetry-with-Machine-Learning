import os
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from accounts.permissions import security_admin_required, security_staff_required
from .models import ModelVersion, ModelEvaluation
from .services.training_pipeline import MLTrainingPipeline
from .services.inference import MLInferenceService
from .services.feature_extractor import FEATURE_NAMES

@security_staff_required
def ml_dashboard_view(request):
    active_version = ModelVersion.objects.filter(is_active=True).first()
    all_versions = ModelVersion.objects.all().order_by('-created_at')

    eval_record = None
    artifact_exists = False
    if active_version:
        eval_record = active_version.evaluations.order_by('-evaluation_date').first()
        artifact_exists = os.path.exists(active_version.artifact_path)

    return render(request, 'ml_engine/ml_dashboard.html', {
        'active_version': active_version,
        'all_versions': all_versions,
        'eval_record': eval_record,
        'artifact_exists': artifact_exists,
        'feature_names': FEATURE_NAMES,
    })


@security_admin_required
def train_model_view(request):
    if request.method == 'POST':
        version_name = request.POST.get('version', f"1.0.{ModelVersion.objects.count() + 1}")
        try:
            model_ver = MLTrainingPipeline.train_model(version_str=version_name)
            messages.success(request, f"Isolation Forest model v{model_ver.version} trained and activated successfully!")
        except Exception as e:
            messages.error(request, f"Model training failed: {str(e)}")
        return redirect('ml_engine:dashboard')
    return redirect('ml_engine:dashboard')


@security_admin_required
def activate_model_view(request, pk):
    target_ver = get_object_or_404(ModelVersion, pk=pk)
    target_ver.set_as_active()
    messages.success(request, f"Model version {target_ver.version} is now active.")
    return redirect('ml_engine:dashboard')

