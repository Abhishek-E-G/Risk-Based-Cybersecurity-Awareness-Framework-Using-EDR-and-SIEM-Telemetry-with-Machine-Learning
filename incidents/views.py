from datetime import timedelta
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.utils import timezone
from django.core.paginator import Paginator
from accounts.permissions import security_staff_required
from awareness.models import AwarenessContent, AwarenessAssignment, AssignmentStatus
from audit.models import AuditLog
from .models import SecurityIncident, IncidentStatus, IncidentSeverity
from .forms import IncidentUpdateForm

@security_staff_required
def incident_list_view(request):
    queryset = SecurityIncident.objects.select_related('user', 'endpoint', 'assigned_analyst').all()

    # Simulation vs Live mode filter
    mode = request.GET.get('mode', '')
    if mode == 'live':
        queryset = queryset.filter(is_simulated=False)
    elif mode == 'simulated':
        queryset = queryset.filter(is_simulated=True)

    status = request.GET.get('status')
    if status:
        queryset = queryset.filter(status=status)

    severity = request.GET.get('severity')
    if severity:
        queryset = queryset.filter(severity=severity)

    search = request.GET.get('search', '').strip()
    if search:
        queryset = queryset.filter(
            incident_key__icontains=search
        ) | queryset.filter(
            title__icontains=search
        ) | queryset.filter(
            user__username__icontains=search
        ) | queryset.filter(
            endpoint__hostname__icontains=search
        )

    queryset = queryset.order_by('-last_seen')
    paginator = Paginator(queryset, 20)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    return render(request, 'incidents/incident_list.html', {
        'page_obj': page_obj,
        'mode': mode,
        'status': status,
        'severity': severity,
        'search': search,
        'statuses': IncidentStatus.choices,
        'severities': IncidentSeverity.choices,
    })


@security_staff_required
def incident_detail_view(request, pk):
    incident = get_object_or_404(
        SecurityIncident.objects.select_related('user', 'endpoint', 'assigned_analyst'),
        pk=pk
    )
    incident_events = incident.incident_events.select_related('event', 'event__endpoint').order_by('event__event_timestamp')

    # Get risk factors if risk_engine is populated
    risk_factors = incident.risk_factors.all().order_by('-contribution')

    # Get recommended awareness assignments linked to this incident
    awareness_assignments = incident.awareness_assignments.select_related('content', 'user').all()
    available_contents = AwarenessContent.objects.filter(published=True).select_related('category').order_by('title')

    if request.method == 'POST':
        action = request.POST.get('action', 'update_incident')
        if action == 'send_awareness':
            if not incident.user:
                messages.error(request, "Cannot send awareness directly: this incident has no attributed user.")
                return redirect('incidents:detail', pk=incident.pk)
            content_id = request.POST.get('content_id')
            content = get_object_or_404(AwarenessContent, pk=content_id, published=True)
            reason = request.POST.get('assignment_reason', '').strip() or (
                f"Assigned by {request.user.username} from incident {incident.incident_key} ({incident.title})."
            )
            existing = AwarenessAssignment.objects.filter(
                user=incident.user,
                content=content,
                status__in=[AssignmentStatus.ASSIGNED, AssignmentStatus.IN_PROGRESS]
            ).first()
            if existing:
                messages.info(request, f"{incident.user.username} already has an active assignment for '{content.title}'.")
            else:
                AwarenessAssignment.objects.create(
                    user=incident.user,
                    content=content,
                    triggering_incident=incident,
                    assignment_reason=reason,
                    status=AssignmentStatus.ASSIGNED,
                    due_at=timezone.now() + timedelta(days=7)
                )
                AuditLog.objects.create(
                    user=request.user,
                    action='INCIDENT_AWARENESS_ASSIGNED',
                    target_entity=f"{incident.incident_key} -> {incident.user.username}",
                    ip_address=request.META.get('REMOTE_ADDR'),
                    details={'content_id': str(content.id), 'content_title': content.title}
                )
                messages.success(request, f"Awareness module '{content.title}' sent to {incident.user.username}.")
            return redirect('incidents:detail', pk=incident.pk)

        if action == 'update_status':
            new_status = request.POST.get('status')
            if new_status in IncidentStatus.values:
                old_status = incident.status
                incident.status = new_status
                if new_status in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE):
                    incident.resolved_at = incident.resolved_at or timezone.now()
                else:
                    incident.resolved_at = None
                incident.save(update_fields=['status', 'resolved_at'])
                AuditLog.objects.create(
                    user=request.user,
                    action='INCIDENT_STATUS_CHANGED',
                    target_entity=incident.incident_key,
                    ip_address=request.META.get('REMOTE_ADDR'),
                    details={'from': old_status, 'to': new_status}
                )
                messages.success(request, f"{incident.incident_key} status changed to {incident.get_status_display()}.")
            else:
                messages.error(request, "Invalid status selected.")
            return redirect('incidents:detail', pk=incident.pk)

        form = IncidentUpdateForm(request.POST, instance=incident)
        if form.is_valid():
            updated = form.save(commit=False)
            if updated.status in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE) and not updated.resolved_at:
                updated.resolved_at = timezone.now()
            updated.save()
            form.save_m2m()
            messages.success(request, f"Incident {incident.incident_key} updated.")
            return redirect('incidents:detail', pk=incident.pk)
    else:
        form = IncidentUpdateForm(instance=incident)

    return render(request, 'incidents/incident_detail.html', {
        'incident': incident,
        'incident_events': incident_events,
        'risk_factors': risk_factors,
        'awareness_assignments': awareness_assignments,
        'available_contents': available_contents,
        'form': form,
        'status_choices': IncidentStatus.choices,
    })

