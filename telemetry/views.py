from django.shortcuts import render, get_object_or_404
from django.core.paginator import Paginator
from accounts.permissions import security_staff_required
from .models import SecurityEvent, EventCategory, EventSeverity

@security_staff_required
def event_list_view(request):
    queryset = SecurityEvent.objects.select_related('endpoint', 'simulation_run').all()

    # Filters
    mode = request.GET.get('mode', '') # 'live', 'simulated', or all
    if mode == 'live':
        queryset = queryset.filter(is_simulated=False)
    elif mode == 'simulated':
        queryset = queryset.filter(is_simulated=True)

    category = request.GET.get('category')
    if category:
        queryset = queryset.filter(event_category=category)

    severity = request.GET.get('severity')
    if severity:
        queryset = queryset.filter(severity=severity)

    search = request.GET.get('search', '').strip()
    if search:
        queryset = queryset.filter(
            username__icontains=search
        ) | queryset.filter(
            process_name__icontains=search
        ) | queryset.filter(
            url__icontains=search
        ) | queryset.filter(
            endpoint__hostname__icontains=search
        )

    queryset = queryset.order_by('-event_timestamp')
    paginator = Paginator(queryset, 25)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    return render(request, 'telemetry/event_list.html', {
        'page_obj': page_obj,
        'mode': mode,
        'category': category,
        'severity': severity,
        'search': search,
        'categories': EventCategory.choices,
        'severities': EventSeverity.choices,
    })


@security_staff_required
def event_detail_view(request, pk):
    event = get_object_or_404(SecurityEvent.objects.select_related('endpoint', 'simulation_run'), pk=pk)
    return render(request, 'telemetry/event_detail.html', {'event': event})

