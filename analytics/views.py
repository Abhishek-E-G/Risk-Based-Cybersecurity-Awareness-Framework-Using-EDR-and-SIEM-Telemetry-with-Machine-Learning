from datetime import timedelta
from django.http import Http404
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Avg, Q
from django.utils import timezone
from accounts.models import User
from endpoints.models import Endpoint
from integrations.models import IntegrationConfiguration
from telemetry.models import SecurityEvent, EventCategory
from incidents.models import SecurityIncident, IncidentStatus, IncidentSeverity
from risk_engine.models import RiskAssessment, RiskLevel, AssessmentMethod
from awareness.models import AwarenessAssignment, AssignmentStatus
from training.models import QuizAttempt
from ml_engine.models import ModelVersion, ModelEvaluation
from accounts.permissions import security_staff_required, security_admin_required
from .models import ResearchExperiment
from .reports import ReportGenerator

# Research Analytics page is hidden. Set to True to show it again (also restore the links in
# templates/base.html and templates/analytics/admin_dashboard.html).
RESEARCH_PAGE_ENABLED = False


@login_required
def dashboard_router_view(request):
    """Directs users to the appropriate role-tailored dashboard."""
    user = request.user
    if user.is_security_admin:
        return redirect('analytics:admin_dashboard')
    elif user.is_security_analyst:
        return redirect('analytics:analyst_dashboard')
    else:
        return redirect('awareness:dashboard')


@security_admin_required
def admin_dashboard_view(request):
    """SOC Executive & Security Administrator Dashboard."""
    now = timezone.now()
    thirty_mins_ago = now - timedelta(minutes=30)
    seven_days_ago = now - timedelta(days=7)

    # Core Metric Cards
    total_users = User.objects.count()
    total_endpoints = Endpoint.objects.count()
    reporting_endpoints = Endpoint.objects.filter(last_seen__gte=thirty_mins_ago).count()
    total_events = SecurityEvent.objects.count()
    open_incidents = SecurityIncident.objects.filter(status__in=[IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]).count()
    critical_high_risks = RiskAssessment.objects.filter(risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]).values('user_id').distinct().count()

    # Awareness Metrics
    total_assignments = AwarenessAssignment.objects.count()
    completed_assignments = AwarenessAssignment.objects.filter(status=AssignmentStatus.COMPLETED).count()
    completion_rate = round((completed_assignments / total_assignments * 100.0), 1) if total_assignments > 0 else 0.0

    # SIEM Integration Status
    primary_siem = IntegrationConfiguration.objects.filter(enabled=True).first()

    # Chart 1: Incident Severity Distribution
    severity_qs = SecurityIncident.objects.values('severity').annotate(count=Count('id'))
    severity_data = {s[0]: 0 for s in IncidentSeverity.choices}
    for row in severity_qs:
        severity_data[row['severity']] = row['count']

    # Chart 2: Risk Level Distribution
    risk_qs = RiskAssessment.objects.values('risk_level').annotate(count=Count('id'))
    risk_data = {r[0]: 0 for r in RiskLevel.choices}
    for row in risk_qs:
        risk_data[row['risk_level']] = row['count']

    # Chart 3: Top Contributing Event Categories
    category_qs = SecurityEvent.objects.values('event_category').annotate(count=Count('id')).order_by('-count')[:5]

    # Recent Incidents
    recent_incidents = SecurityIncident.objects.select_related('user', 'endpoint').order_by('-last_seen')[:8]

    # User Risk Watchlist (ordered by highest active risk score)
    user_risk_watchlist = []
    for u in User.objects.select_related('department').filter(is_active=True):
        # Prioritize highest risk among open/investigating incidents so lower-severity rules never mask a HIGH/CRITICAL incident
        latest_ra = (
            RiskAssessment.objects.filter(
                user=u,
                incident__status__in=[IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]
            ).order_by('-risk_score', '-assessed_at').first()
            or RiskAssessment.objects.filter(user=u).order_by('-risk_score', '-assessed_at').first()
        )
        open_inc_count = SecurityIncident.objects.filter(
            user=u, status__in=[IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]
        ).count()
        pending_training = AwarenessAssignment.objects.filter(
            user=u, status__in=[AssignmentStatus.ASSIGNED, AssignmentStatus.IN_PROGRESS]
        ).count()
        user_risk_watchlist.append({
            'user': u,
            'risk_score': latest_ra.risk_score if latest_ra else 0.0,
            'risk_level': latest_ra.risk_level if latest_ra else RiskLevel.LOW,
            'assessment_method': latest_ra.get_assessment_method_display() if latest_ra else 'No Incidents',
            'open_incidents': open_inc_count,
            'pending_training': pending_training,
        })
    user_risk_watchlist.sort(key=lambda x: x['risk_score'], reverse=True)

    return render(request, 'analytics/admin_dashboard.html', {
        'total_users': total_users,
        'total_endpoints': total_endpoints,
        'reporting_endpoints': reporting_endpoints,
        'total_events': total_events,
        'open_incidents': open_incidents,
        'critical_high_risks': critical_high_risks,
        'total_assignments': total_assignments,
        'completed_assignments': completed_assignments,
        'completion_rate': completion_rate,
        'primary_siem': primary_siem,
        'severity_data': severity_data,
        'risk_data': risk_data,
        'category_qs': category_qs,
        'recent_incidents': recent_incidents,
        'user_risk_watchlist': user_risk_watchlist,
    })


@security_staff_required
def analyst_dashboard_view(request):
    """SOC Security Analyst Operational Dashboard."""
    open_incidents = SecurityIncident.objects.filter(
        status__in=[IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]
    ).select_related('user', 'endpoint', 'assigned_analyst').order_by('-risk_score', '-last_seen')

    recent_events = SecurityEvent.objects.select_related('endpoint').order_by('-event_timestamp')[:15]
    high_risk_assessments = RiskAssessment.objects.filter(
        risk_level__in=[RiskLevel.HIGH, RiskLevel.CRITICAL]
    ).select_related('user', 'endpoint').order_by('-assessed_at')[:10]

    return render(request, 'analytics/analyst_dashboard.html', {
        'open_incidents': open_incidents,
        'recent_events': recent_events,
        'high_risk_assessments': high_risk_assessments,
    })


@security_staff_required
def research_analytics_view(request):
    """Academic Research Evaluation Dashboard comparing Rule, ML, and Hybrid methodologies."""
    if not RESEARCH_PAGE_ENABLED:
        raise Http404("Page not available.")
    experiments = ResearchExperiment.objects.all().order_by('-created_at')
    active_model = ModelVersion.objects.filter(is_active=True).first()
    model_eval = active_model.evaluations.order_by('-evaluation_date').first() if active_model else None

    # Quiz outcome improvement (Pre vs Post training proxy)
    all_attempts = QuizAttempt.objects.all()
    avg_score = all_attempts.aggregate(avg=Avg('score'))['avg'] or 0.0
    pass_rate = round((all_attempts.filter(passed=True).count() / all_attempts.count() * 100.0), 1) if all_attempts.exists() else 0.0

    # Score comparison: Rule-only vs Hybrid
    hybrid_assessments = RiskAssessment.objects.filter(assessment_method=AssessmentMethod.HYBRID)
    avg_hybrid = hybrid_assessments.aggregate(avg=Avg('risk_score'))['avg'] or 0.0
    avg_rule = hybrid_assessments.aggregate(avg=Avg('rule_score'))['avg'] or 0.0

    return render(request, 'analytics/research_analytics.html', {
        'experiments': experiments,
        'active_model': active_model,
        'model_eval': model_eval,
        'avg_score': round(avg_score, 1),
        'pass_rate': pass_rate,
        'avg_hybrid': round(avg_hybrid, 1),
        'avg_rule': round(avg_rule, 1),
    })


@security_staff_required
def export_events_view(request):
    mode = request.GET.get('mode', '')
    return ReportGenerator.export_events_csv(mode)


@security_staff_required
def export_incidents_view(request):
    mode = request.GET.get('mode', '')
    return ReportGenerator.export_incidents_csv(mode)


@security_staff_required
def export_risk_view(request):
    return ReportGenerator.export_risk_assessments_csv()


@security_staff_required
def export_awareness_view(request):
    return ReportGenerator.export_awareness_outcomes_csv()

