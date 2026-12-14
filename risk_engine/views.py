from django.shortcuts import render, get_object_or_404
from django.core.paginator import Paginator
from django.db.models import Avg, Count
from accounts.permissions import security_staff_required
from .models import RiskAssessment, RiskFactor, RiskLevel, AssessmentMethod

@security_staff_required
def risk_dashboard_view(request):
    assessments = RiskAssessment.objects.select_related('user', 'endpoint', 'incident').all()

    # Filter by user or endpoint
    user_id = request.GET.get('user_id')
    if user_id:
        assessments = assessments.filter(user_id=user_id)

    level = request.GET.get('level')
    if level:
        assessments = assessments.filter(risk_level=level)

    method = request.GET.get('method')
    if method:
        assessments = assessments.filter(assessment_method=method)

    assessments = assessments.order_by('-assessed_at')

    # Aggregations for charts
    total_assessments = assessments.count()
    level_counts = {
        'LOW': assessments.filter(risk_level=RiskLevel.LOW).count(),
        'MEDIUM': assessments.filter(risk_level=RiskLevel.MEDIUM).count(),
        'HIGH': assessments.filter(risk_level=RiskLevel.HIGH).count(),
        'CRITICAL': assessments.filter(risk_level=RiskLevel.CRITICAL).count(),
    }

    method_counts = {
        'RULE_ONLY': assessments.filter(assessment_method=AssessmentMethod.RULE_ONLY).count(),
        'HYBRID': assessments.filter(assessment_method=AssessmentMethod.HYBRID).count(),
        'ML_ONLY': assessments.filter(assessment_method=AssessmentMethod.ML_ONLY).count(),
    }

    # Top contributing factors
    top_factors = RiskFactor.objects.values('factor_name').annotate(
        count=Count('id'),
        avg_contribution=Avg('contribution')
    ).order_by('-count')[:5]

    paginator = Paginator(assessments, 20)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    return render(request, 'risk_engine/risk_dashboard.html', {
        'page_obj': page_obj,
        'total_assessments': total_assessments,
        'level_counts': level_counts,
        'method_counts': method_counts,
        'top_factors': top_factors,
        'levels': RiskLevel.choices,
        'methods': AssessmentMethod.choices,
        'current_level': level,
        'current_method': method,
    })


@security_staff_required
def assessment_detail_view(request, pk):
    assessment = get_object_or_404(
        RiskAssessment.objects.select_related('user', 'endpoint', 'incident'),
        pk=pk
    )
    factors = []
    if assessment.incident:
        factors = assessment.incident.risk_factors.all().order_by('-contribution')

    return render(request, 'risk_engine/assessment_detail.html', {
        'assessment': assessment,
        'factors': factors,
    })

