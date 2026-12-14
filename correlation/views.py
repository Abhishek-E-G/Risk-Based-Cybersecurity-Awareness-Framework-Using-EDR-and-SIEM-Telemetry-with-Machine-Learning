from django.http import Http404
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from accounts.permissions import security_admin_required
from audit.models import AuditLog
from .models import CorrelationRuleConfig
from .forms import CorrelationRuleForm
from .services.engine import CorrelationEngine

@security_admin_required
def rule_list_view(request):
    rules = CorrelationRuleConfig.objects.all().order_by('rule_code')
    if not rules.exists():
        # Seed standard default rules if not initialized
        _seed_default_rules()
        rules = CorrelationRuleConfig.objects.all().order_by('rule_code')

    return render(request, 'correlation/rule_list.html', {'rules': rules})


@security_admin_required
def toggle_rule_view(request, pk):
    rule = get_object_or_404(CorrelationRuleConfig, pk=pk)
    rule.enabled = not rule.enabled
    rule.save(update_fields=['enabled'])
    messages.info(request, f"Rule {rule.rule_code} is now {'Enabled' if rule.enabled else 'Disabled'}.")
    return redirect('correlation:rules')


@security_admin_required
def rule_create_view(request):
    if request.method == 'POST':
        form = CorrelationRuleForm(request.POST)
        if form.is_valid():
            rule = form.save()
            AuditLog.objects.create(
                user=request.user,
                action='CORRELATION_RULE_CREATED',
                target_entity=rule.rule_code,
                ip_address=request.META.get('REMOTE_ADDR'),
                details={'name': rule.name, 'threshold': rule.threshold_count, 'window_min': rule.time_window_minutes}
            )
            messages.success(request, f"Correlation rule '{rule.rule_code}' created.")
            return redirect('correlation:rules')
    else:
        form = CorrelationRuleForm()
    return render(request, 'correlation/rule_form.html', {'form': form, 'title': 'Add Correlation Rule'})


@security_admin_required
def rule_edit_view(request, pk):
    rule = get_object_or_404(CorrelationRuleConfig, pk=pk)
    if request.method == 'POST':
        form = CorrelationRuleForm(request.POST, instance=rule)
        if form.is_valid():
            rule = form.save()
            AuditLog.objects.create(
                user=request.user,
                action='CORRELATION_RULE_UPDATED',
                target_entity=rule.rule_code,
                ip_address=request.META.get('REMOTE_ADDR'),
                details={'name': rule.name, 'threshold': rule.threshold_count, 'window_min': rule.time_window_minutes, 'enabled': rule.enabled}
            )
            messages.success(request, f"Correlation rule '{rule.rule_code}' updated.")
            return redirect('correlation:rules')
    else:
        form = CorrelationRuleForm(instance=rule)
    return render(request, 'correlation/rule_form.html', {'form': form, 'title': f"Edit Rule: {rule.rule_code}", 'rule': rule})


@security_admin_required
def rule_delete_view(request, pk):
    rule = get_object_or_404(CorrelationRuleConfig, pk=pk)
    if request.method == 'POST':
        code = rule.rule_code
        rule.delete()
        AuditLog.objects.create(
            user=request.user,
            action='CORRELATION_RULE_DELETED',
            target_entity=code,
            ip_address=request.META.get('REMOTE_ADDR'),
            details={'deleted_id': str(pk)}
        )
        messages.success(request, f"Correlation rule '{code}' deleted.")
        return redirect('correlation:rules')
    return render(request, 'correlation/rule_delete.html', {'rule': rule})


CORRELATION_TRIGGER_ENABLED = False


@security_admin_required
def trigger_correlation_view(request):
    # Manual correlation scan has been removed from the UI; the URL is disabled too.
    if not CORRELATION_TRIGGER_ENABLED:
        raise Http404("Page not available.")
    incidents = CorrelationEngine.run_correlation(time_window_minutes=1440)
    messages.success(request, f"Correlation run complete. Processed and updated {len(incidents)} incidents.")
    return redirect('incidents:list')


def _seed_default_rules():
    default_rules = [
        ('RULE_A_FAILED_AUTH', 'Repeated Authentication Failures', '5+ failed logins within 5-minute sliding window', 5, 5, 'MEDIUM', 15.0),
        ('RULE_B_SUCCESS_AFTER_FAILURES', 'Successful Login After Failed Attempts', 'Successful login shortly following repeated authentication failures', 10, 3, 'MEDIUM', 20.0),
        ('RULE_C_AUTH_PLUS_WEB', 'Authentication Anomaly + Flagged Web Traffic', 'Credential anomaly followed by suspicious URL or domain query', 15, 1, 'HIGH', 35.0),
        ('RULE_D_PROCESS_AFTER_DOWNLOAD', 'Process Execution Following Suspicious Download', 'Executable or script execution spawned shortly after suspicious file creation', 15, 1, 'HIGH', 40.0),
        ('RULE_E_MULTIPLE_ENDPOINT_ALERTS', 'High Density Endpoint Alert Cluster', '4 or more disparate security alerts on single host within 30 minutes', 30, 4, 'HIGH', 30.0),
        ('RULE_F_UNUSUAL_LOGIN_CONTEXT', 'Unusual Login Context / Off-Hours Activity', 'Authentication during unusual hours (00:00 - 05:00 UTC) or new context', 60, 1, 'LOW', 10.0),
        ('RULE_G_REPEATED_RISKY_BEHAVIOR', 'Recurring Security Incidents', 'User involved in 2 or more distinct incidents over rolling 7-day period', 10080, 2, 'HIGH', 45.0),
    ]
    for code, name, desc, window, thresh, sev, risk in default_rules:
        CorrelationRuleConfig.objects.get_or_create(
            rule_code=code,
            defaults={
                'name': name,
                'description': desc,
                'time_window_minutes': window,
                'threshold_count': thresh,
                'default_severity': sev,
                'base_risk_contribution': risk,
                'enabled': True
            }
        )

