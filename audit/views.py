from django.shortcuts import render
from django.core.paginator import Paginator
from accounts.permissions import security_admin_required
from .models import AuditLog

@security_admin_required
def audit_log_list_view(request):
    logs = AuditLog.objects.select_related('user').all()
    action = request.GET.get('action')
    if action:
        logs = logs.filter(action__icontains=action)

    logs = logs.order_by('-timestamp')
    paginator = Paginator(logs, 25)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    return render(request, 'audit/audit_list.html', {'page_obj': page_obj, 'action': action})

