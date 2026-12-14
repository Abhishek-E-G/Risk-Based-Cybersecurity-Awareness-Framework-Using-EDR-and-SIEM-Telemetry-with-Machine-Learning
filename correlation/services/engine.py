import logging
import uuid
from datetime import timedelta
from typing import List, Dict, Any, Optional
from django.utils import timezone
from django.db import transaction
from django.contrib.auth import get_user_model
from telemetry.models import SecurityEvent, EventType, EventCategory
from incidents.models import SecurityIncident, IncidentEvent, IncidentSeverity, IncidentStatus
from endpoints.models import Endpoint

logger = logging.getLogger(__name__)
User = get_user_model()

class CorrelationEngine:
    """
    Deterministic, rule-based event correlation engine implementing Rules A through G.
    Correlates across time windows, users, and endpoints, avoiding duplicate incidents.
    """

    @classmethod
    def _is_rule_enabled(cls, rule_code: str) -> bool:
        from correlation.models import CorrelationRuleConfig
        cfg = CorrelationRuleConfig.objects.filter(rule_code=rule_code).first()
        return cfg.enabled if cfg is not None else True

    @classmethod
    def run_correlation(cls, time_window_minutes: int = 60, is_simulated: Optional[bool] = None) -> List[SecurityIncident]:
        """
        Executes all active correlation rules over recently ingested events.
        """
        now = timezone.now()
        start_time = now - timedelta(minutes=time_window_minutes)

        events_qs = SecurityEvent.objects.filter(
            event_timestamp__gte=start_time
        ).select_related('endpoint')

        if is_simulated is not None:
            events_qs = events_qs.filter(is_simulated=is_simulated)

        events = list(events_qs.order_by('event_timestamp'))
        created_or_updated_incidents = []

        # Rule evaluation routines (respecting CorrelationRuleConfig.enabled)
        if cls._is_rule_enabled('RULE_C_AUTH_PLUS_WEB'):
            created_or_updated_incidents.extend(cls._evaluate_rule_c_auth_plus_web(events))

        if cls._is_rule_enabled('RULE_D_PROCESS_AFTER_DOWNLOAD'):
            created_or_updated_incidents.extend(cls._evaluate_rule_d_download_and_process(events))

        if cls._is_rule_enabled('RULE_B_SUCCESS_AFTER_FAILURES'):
            created_or_updated_incidents.extend(cls._evaluate_rule_b_success_after_failures(events))

        if cls._is_rule_enabled('RULE_A_FAILED_AUTH'):
            created_or_updated_incidents.extend(cls._evaluate_rule_a_repeated_failures(events))

        if cls._is_rule_enabled('RULE_E_MULTIPLE_ENDPOINT_ALERTS'):
            created_or_updated_incidents.extend(cls._evaluate_rule_e_multiple_endpoint_alerts(events))

        if cls._is_rule_enabled('RULE_F_UNUSUAL_LOGIN_CONTEXT'):
            created_or_updated_incidents.extend(cls._evaluate_rule_f_unusual_context(events))

        if cls._is_rule_enabled('RULE_G_REPEATED_RISKY_BEHAVIOR'):
            created_or_updated_incidents.extend(cls._evaluate_rule_g_repeated_risky_behavior(events))

        # Trigger risk scoring and awareness recommendations for affected incidents
        try:
            from risk_engine.services.risk_calculator import RiskEngineService
            from awareness.services.recommender import AwarenessRecommenderService

            for inc in set(created_or_updated_incidents):
                assessment = RiskEngineService.assess_incident_risk(inc)
                AwarenessRecommenderService.generate_recommendations_for_incident(inc, assessment)
        except Exception as e:
            logger.warning("Post-correlation risk/awareness processing: %s", str(e))

        return list(set(created_or_updated_incidents))

    @classmethod
    def _get_or_create_incident(
        cls,
        rule_code: str,
        title: str,
        description: str,
        severity: str,
        user_obj: Optional[User],
        endpoint_obj: Optional[Endpoint],
        is_simulated: bool,
        events_with_roles: List[tuple]
    ) -> SecurityIncident:
        """Helper to create or update an incident and associate supporting events."""
        if not events_with_roles:
            return None

        sorted_events = sorted([e for e, _ in events_with_roles], key=lambda x: x.event_timestamp)
        first_ts = sorted_events[0].event_timestamp
        last_ts = sorted_events[-1].event_timestamp

        # Look for open/investigating incident matching rule and entity
        incident = SecurityIncident.objects.filter(
            correlation_rule=rule_code,
            status__in=[IncidentStatus.OPEN, IncidentStatus.INVESTIGATING],
            endpoint=endpoint_obj,
            is_simulated=is_simulated
        )
        if user_obj:
            incident = incident.filter(user=user_obj)
        incident = incident.first()

        if not incident:
            count = SecurityIncident.objects.count() + 1
            incident_key = f"INC-{timezone.now().year}-{count:04d}"
            incident = SecurityIncident.objects.create(
                incident_key=incident_key,
                title=title,
                description=description,
                incident_type=rule_code,
                severity=severity,
                status=IncidentStatus.OPEN,
                user=user_obj,
                endpoint=endpoint_obj,
                correlation_rule=rule_code,
                first_seen=first_ts,
                last_seen=last_ts,
                is_simulated=is_simulated
            )
        else:
            if last_ts > incident.last_seen:
                incident.last_seen = last_ts
                incident.save(update_fields=['last_seen'])

        # Attach events
        for event, role in events_with_roles:
            IncidentEvent.objects.get_or_create(
                incident=incident,
                event=event,
                defaults={'role_in_sequence': role, 'contribution_weight': 1.0}
            )

        return incident

    @classmethod
    def _evaluate_rule_a_repeated_failures(cls, events: List[SecurityEvent]) -> List[SecurityIncident]:
        """Rule A: 5+ failed authentication events within 5 minutes for same user/endpoint."""
        incidents = []
        user_failures: Dict[str, List[SecurityEvent]] = {}
        for ev in events:
            if ev.event_type == EventType.AUTH_FAILURE and ev.username:
                user_failures.setdefault(ev.username, []).append(ev)

        for username, ev_list in user_failures.items():
            if len(ev_list) >= 5:
                # Check 5-minute sliding window
                ev_list_sorted = sorted(ev_list, key=lambda x: x.event_timestamp)
                for i in range(len(ev_list_sorted) - 4):
                    window = ev_list_sorted[i:i+5]
                    diff = (window[-1].event_timestamp - window[0].event_timestamp).total_seconds()
                    if diff <= 300: # 5 minutes
                        user_obj = User.objects.filter(username=username).first()
                        endpoint_obj = window[-1].endpoint
                        is_sim = any(e.is_simulated for e in window)
                        roles = [(e, 'FAILED_AUTH_SERIES') for e in window]
                        inc = cls._get_or_create_incident(
                            rule_code='RULE_A_FAILED_AUTH',
                            title=f"Repeated Authentication Failures for {username}",
                            description=f"Observed 5 or more failed login attempts within 5 minutes for user '{username}'.",
                            severity=IncidentSeverity.MEDIUM,
                            user_obj=user_obj,
                            endpoint_obj=endpoint_obj,
                            is_simulated=is_sim,
                            events_with_roles=roles
                        )
                        if inc:
                            incidents.append(inc)
                        break
        return incidents

    @classmethod
    def _evaluate_rule_b_success_after_failures(cls, events: List[SecurityEvent]) -> List[SecurityIncident]:
        """Rule B: Successful login shortly (within 10 min) after repeated failures."""
        incidents = []
        user_events: Dict[str, List[SecurityEvent]] = {}
        for ev in events:
            if ev.username:
                user_events.setdefault(ev.username, []).append(ev)

        for username, u_events in user_events.items():
            sorted_u = sorted(u_events, key=lambda x: x.event_timestamp)
            for idx, ev in enumerate(sorted_u):
                if ev.event_type == EventType.AUTH_SUCCESS:
                    # Look back up to 10 minutes for failed attempts
                    recent_fails = [
                        e for e in sorted_u[:idx]
                        if e.event_type == EventType.AUTH_FAILURE
                        and 0 <= (ev.event_timestamp - e.event_timestamp).total_seconds() <= 600
                    ]
                    if len(recent_fails) >= 3:
                        user_obj = User.objects.filter(username=username).first()
                        endpoint_obj = ev.endpoint
                        is_sim = any(e.is_simulated for e in recent_fails + [ev])
                        roles = [(f, 'PRIOR_FAILED_AUTH') for f in recent_fails] + [(ev, 'TRIGGERING_SUCCESS_LOGIN')]
                        inc = cls._get_or_create_incident(
                            rule_code='RULE_B_SUCCESS_AFTER_FAILURES',
                            title=f"Successful Login After Authentication Failures: {username}",
                            description=f"User '{username}' successfully authenticated after {len(recent_fails)} consecutive failures within 10 minutes.",
                            severity=IncidentSeverity.MEDIUM,
                            user_obj=user_obj,
                            endpoint_obj=endpoint_obj,
                            is_simulated=is_sim,
                            events_with_roles=roles
                        )
                        if inc:
                            incidents.append(inc)
        return incidents

    @classmethod
    def _evaluate_rule_c_auth_plus_web(cls, events: List[SecurityEvent]) -> List[SecurityIncident]:
        """Rule C: Repeated failures + successful login + suspicious/malicious web activity within 15 mins."""
        incidents = []
        user_events: Dict[str, List[SecurityEvent]] = {}
        for ev in events:
            if ev.username:
                user_events.setdefault(ev.username, []).append(ev)

        for username, u_events in user_events.items():
            sorted_u = sorted(u_events, key=lambda x: x.event_timestamp)
            success_logins = [e for e in sorted_u if e.event_type == EventType.AUTH_SUCCESS]
            web_alerts = [e for e in sorted_u if e.event_category == EventCategory.WEB_BROWSING or (e.url and ('test' in e.url or 'malicious' in e.url or 'phish' in e.url))]

            for s_ev in success_logins:
                # Look for matching web alerts within 15 min of success login
                close_web = [
                    w for w in web_alerts
                    if abs((w.event_timestamp - s_ev.event_timestamp).total_seconds()) <= 900
                ]
                # Check for prior failures
                prior_fails = [
                    f for f in sorted_u
                    if f.event_type == EventType.AUTH_FAILURE
                    and 0 <= (s_ev.event_timestamp - f.event_timestamp).total_seconds() <= 600
                ]
                if close_web and len(prior_fails) >= 2:
                    user_obj = User.objects.filter(username=username).first()
                    endpoint_obj = s_ev.endpoint
                    is_sim = any(e.is_simulated for e in prior_fails + [s_ev] + close_web)
                    roles = [(f, 'PRIOR_FAILED_AUTH') for f in prior_fails] + \
                            [(s_ev, 'SUCCESSFUL_LOGIN')] + \
                            [(w, 'SUSPICIOUS_WEB_ACCESS') for w in close_web]
                    inc = cls._get_or_create_incident(
                        rule_code='RULE_C_AUTH_PLUS_WEB',
                        title=f"Authentication Anomaly Coupled with Suspicious Web Activity: {username}",
                        description=f"Identified credential stress followed by successful login and immediate visit to flagged URL '{close_web[0].url}'.",
                        severity=IncidentSeverity.HIGH,
                        user_obj=user_obj,
                        endpoint_obj=endpoint_obj,
                        is_simulated=is_sim,
                        events_with_roles=roles
                    )
                    if inc:
                        incidents.append(inc)
        return incidents

    @classmethod
    def _evaluate_rule_d_download_and_process(cls, events: List[SecurityEvent]) -> List[SecurityIncident]:
        """Rule D: Suspicious download/file creation followed by process execution within 15 minutes."""
        incidents = []
        for ev in events:
            if ev.event_type == EventType.PROCESS_CREATION or ev.event_category == EventCategory.PROCESS_EXECUTION:
                # Look back 15 minutes for file creation on same endpoint or user
                close_files = [
                    f for f in events
                    if f.event_type == EventType.FILE_CREATION
                    and (f.endpoint == ev.endpoint or (f.username and f.username == ev.username))
                    and 0 <= (ev.event_timestamp - f.event_timestamp).total_seconds() <= 900
                ]
                if close_files:
                    is_sim = any(e.is_simulated for e in close_files + [ev])
                    user_obj = User.objects.filter(username=ev.username).first() if ev.username else None
                    endpoint_obj = ev.endpoint
                    roles = [(f, 'SUSPICIOUS_FILE_DOWNLOAD') for f in close_files] + [(ev, 'PROCESS_EXECUTION')]
                    inc = cls._get_or_create_incident(
                        rule_code='RULE_D_PROCESS_AFTER_DOWNLOAD',
                        title=f"Suspicious Process Execution Following File Download on {endpoint_obj.hostname if endpoint_obj else 'Endpoint'}",
                        description=f"Process '{ev.process_name or 'Executable'}' spawned shortly after file creation '{close_files[0].file_path or 'file'}'.",
                        severity=IncidentSeverity.HIGH,
                        user_obj=user_obj,
                        endpoint_obj=endpoint_obj,
                        is_simulated=is_sim,
                        events_with_roles=roles
                    )
                    if inc:
                        incidents.append(inc)
        return incidents

    @classmethod
    def _evaluate_rule_e_multiple_endpoint_alerts(cls, events: List[SecurityEvent]) -> List[SecurityIncident]:
        """Rule E: 4+ alerts on same endpoint within 30 minutes."""
        incidents = []
        endpoint_map: Dict[str, List[SecurityEvent]] = {}
        for ev in events:
            if ev.endpoint:
                endpoint_map.setdefault(str(ev.endpoint.id), []).append(ev)

        for ep_id, ep_events in endpoint_map.items():
            if len(ep_events) >= 4:
                ep_events_sorted = sorted(ep_events, key=lambda x: x.event_timestamp)
                diff = (ep_events_sorted[-1].event_timestamp - ep_events_sorted[0].event_timestamp).total_seconds()
                if diff <= 1800:
                    endpoint_obj = ep_events_sorted[0].endpoint
                    user_obj = endpoint_obj.assigned_user if endpoint_obj else None
                    is_sim = any(e.is_simulated for e in ep_events_sorted)
                    roles = [(e, 'MULTIPLE_ENDPOINT_ALERT') for e in ep_events_sorted]
                    inc = cls._get_or_create_incident(
                        rule_code='RULE_E_MULTIPLE_ENDPOINT_ALERTS',
                        title=f"Cluster of Security Alerts on {endpoint_obj.hostname}",
                        description=f"High density of security events ({len(ep_events_sorted)} alerts) observed on {endpoint_obj.hostname} within 30 minutes.",
                        severity=IncidentSeverity.HIGH,
                        user_obj=user_obj,
                        endpoint_obj=endpoint_obj,
                        is_simulated=is_sim,
                        events_with_roles=roles
                    )
                    if inc:
                        incidents.append(inc)
        return incidents

    @classmethod
    def _evaluate_rule_f_unusual_context(cls, events: List[SecurityEvent]) -> List[SecurityIncident]:
        """Rule F: Login or activity outside baseline hours (e.g. 00:00 to 05:00) or new endpoint context."""
        incidents = []
        for ev in events:
            if ev.event_type == EventType.AUTH_SUCCESS and ev.username:
                # Contextual check: overnight hour (between 00:00 and 05:00 UTC)
                hour = ev.event_timestamp.hour
                if 0 <= hour <= 4:
                    user_obj = User.objects.filter(username=ev.username).first()
                    endpoint_obj = ev.endpoint
                    roles = [(ev, 'OFF_HOURS_AUTH_SUCCESS')]
                    inc = cls._get_or_create_incident(
                        rule_code='RULE_F_UNUSUAL_LOGIN_CONTEXT',
                        title=f"Unusual Off-Hours Authentication for {ev.username}",
                        description=f"User '{ev.username}' authenticated at unusual off-hours ({ev.event_timestamp.strftime('%H:%M')} UTC). Contextual risk indicator.",
                        severity=IncidentSeverity.LOW,
                        user_obj=user_obj,
                        endpoint_obj=endpoint_obj,
                        is_simulated=ev.is_simulated,
                        events_with_roles=roles
                    )
                    if inc:
                        incidents.append(inc)
        return incidents

    @classmethod
    def _evaluate_rule_g_repeated_risky_behavior(cls, events: List[SecurityEvent]) -> List[SecurityIncident]:
        """Rule G: User involved in recurring incidents over past 7 days."""
        incidents = []
        # Find users with open incidents
        cutoff = timezone.now() - timedelta(days=7)
        for user in User.objects.filter(is_active=True):
            recent_incident_count = SecurityIncident.objects.filter(
                user=user,
                first_seen__gte=cutoff
            ).exclude(correlation_rule='RULE_G_REPEATED_RISKY_BEHAVIOR').count()

            if recent_incident_count >= 2:
                # Find matching events
                user_evs = [e for e in events if e.username == user.username]
                if user_evs:
                    roles = [(e, 'CHRONIC_RISK_EVIDENCE') for e in user_evs[:5]]
                    inc = cls._get_or_create_incident(
                        rule_code='RULE_G_REPEATED_RISKY_BEHAVIOR',
                        title=f"Chronic Risky Security Behavior: {user.username}",
                        description=f"User '{user.username}' has triggered {recent_incident_count} security incidents within the past 7 days, indicating recurring awareness gaps.",
                        severity=IncidentSeverity.HIGH,
                        user_obj=user,
                        endpoint_obj=user_evs[0].endpoint if user_evs else None,
                        is_simulated=any(e.is_simulated for e in user_evs),
                        events_with_roles=roles
                    )
                    if inc:
                        incidents.append(inc)
        return incidents

