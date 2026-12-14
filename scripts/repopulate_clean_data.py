#!/usr/bin/env python
"""
Cleans all simulated/mock data (preserving live Sysmon telemetry and admin accounts)
and repopulates clean, consistent multi-user data across CRITICAL, HIGH, MEDIUM, and LOW risk tiers.
Each user has a single consistent RiskAssessment & Incident score across every page.
"""
import os
import sys
import uuid
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
django.setup()

from django.contrib.auth import get_user_model
from django.utils import timezone
from accounts.models import Department, UserRole
from endpoints.models import Endpoint, EndpointStatus, TelemetrySource
from telemetry.models import SecurityEvent, SimulationRun, EventType, EventCategory, EventSeverity
from incidents.models import SecurityIncident, IncidentEvent, IncidentSeverity, IncidentStatus
from risk_engine.models import RiskFactor, RiskAssessment
from risk_engine.services.risk_calculator import RiskEngineService
from awareness.models import AwarenessCategory, AwarenessContent, AwarenessAssignment, AssignmentStatus
from awareness.services.recommender import AwarenessRecommenderService
from training.models import Quiz, QuizAttempt
from training.views import seed_sample_questions_for_quiz
from ml_engine.services.training_pipeline import MLTrainingPipeline
from ml_engine.models import ModelVersion

User = get_user_model()


def clear_mock_data():
    print("[*] Clearing previous mock/simulation data (preserving live SYSMON events)...")
    QuizAttempt.objects.all().delete()
    AwarenessAssignment.objects.all().delete()
    RiskFactor.objects.all().delete()
    RiskAssessment.objects.filter(incident__is_simulated=True).delete()
    RiskAssessment.objects.filter(incident__isnull=True).delete()
    IncidentEvent.objects.filter(incident__is_simulated=True).delete()
    SecurityIncident.objects.filter(is_simulated=True).delete()
    SecurityEvent.objects.filter(is_simulated=True).delete()
    SimulationRun.objects.all().delete()

    # Remove synthetic endpoints (keep real live endpoints like Lenovo)
    Endpoint.objects.filter(telemetry_source=TelemetrySource.SIMULATION).delete()
    # Remove placeholder endpoints from seed_demo_data.py that have no telemetry attached
    Endpoint.objects.filter(
        hostname__in=['SEC-LAB-WS01', 'ENG-DEV-WS02', 'FIN-LAPTOP-WS03'],
        security_events__isnull=True, incidents__isnull=True,
    ).delete()

    # Remove old test normal users (keep admin, sec_admin, sec_analyst)
    User.objects.filter(role=UserRole.NORMAL_USER).delete()


def ensure_foundation():
    depts = [
        ('Security Operations Center', 'SOC', 'Primary 24/7 security monitoring team'),
        ('Threat Intelligence', 'CTI', 'Adversary analysis and detection engineering'),
        ('Software Engineering', 'ENG', 'Product development and cloud infrastructure'),
        ('Human Resources', 'HR', 'People operations and onboarding'),
        ('Finance & Accounting', 'FIN', 'Corporate billing and payroll'),
    ]
    dept_map = {}
    for name, code, desc in depts:
        d, _ = Department.objects.get_or_create(code=code, defaults={'name': name, 'description': desc})
        dept_map[code] = d

    # Ensure admin/analyst accounts exist
    staff_users = [
        ('admin', 'admin@enterprise.local', 'AdminPassword123!', UserRole.SUPER_ADMIN, dept_map['SOC'], True, True),
        ('sec_admin', 'secadmin@enterprise.local', 'SecAdminPassword123!', UserRole.SECURITY_ADMIN, dept_map['SOC'], True, False),
        ('sec_analyst', 'analyst@enterprise.local', 'AnalystPassword123!', UserRole.SECURITY_ANALYST, dept_map['SOC'], True, False),
    ]
    for uname, email, pwd, role, dept, is_staff, is_super in staff_users:
        u = User.objects.filter(username=uname).first()
        if not u:
            User.objects.create_user(
                username=uname, email=email, password=pwd,
                role=role, department=dept, is_staff=is_staff, is_superuser=is_super
            )

    AwarenessRecommenderService.seed_initial_awareness_curriculum()
    for content in AwarenessContent.objects.all():
        quiz, _ = Quiz.objects.get_or_create(
            content=content,
            defaults={
                'title': f"{content.title} Assessment Quiz",
                'description': f"Evaluate your mastery of key defense principles in {content.title}.",
                'passing_score': 70.0,
                'max_attempts': 5,
                'is_active': True,
            }
        )
        if not quiz.questions.exists():
            seed_sample_questions_for_quiz(quiz)

    if not ModelVersion.objects.filter(is_active=True).exists():
        MLTrainingPipeline.train_model(version_str="1.0.0", random_seed=42)

    return dept_map


def create_user_with_endpoint(username, first_name, last_name, dept, hostname, ip):
    user = User.objects.create_user(
        username=username,
        email=f"{username}@enterprise.local",
        password="UserPassword123!",
        first_name=first_name,
        last_name=last_name,
        role=UserRole.NORMAL_USER,
        department=dept,
    )
    endpoint = Endpoint.objects.create(
        hostname=hostname,
        agent_id=f"sim-agent-{hostname.lower()}",
        operating_system="Windows 11 Enterprise (23H2)",
        ip_address=ip,
        assigned_user=user,
        status=EndpointStatus.ACTIVE,
        telemetry_source=TelemetrySource.SIMULATION,
        last_seen=timezone.now(),
    )
    return user, endpoint


def create_event(sim_run, user, endpoint, ts, ev_type, ev_cat, sev, **kwargs):
    return SecurityEvent.objects.create(
        source_event_id=f"pop_{user.username}_{uuid.uuid4().hex[:10]}",
        source_type="SIMULATION",
        event_timestamp=ts,
        username=user.username,
        endpoint=endpoint,
        event_type=ev_type,
        event_category=ev_cat,
        severity=sev,
        is_simulated=True,
        simulation_run=sim_run,
        **kwargs,
    )


def create_incident_and_assess(key, title, desc, rule_code, sev, status, user, endpoint, events_with_roles):
    sorted_evs = sorted([e for e, _ in events_with_roles], key=lambda x: x.event_timestamp)
    while SecurityIncident.objects.filter(incident_key=key).exists():
        prefix, year, num = key.split('-')
        key = f"{prefix}-{year}-{int(num) + 1:04d}"
    inc = SecurityIncident.objects.create(
        incident_key=key,
        title=title,
        description=desc,
        incident_type=rule_code,
        severity=sev,
        status=status,
        user=user,
        endpoint=endpoint,
        correlation_rule=rule_code,
        first_seen=sorted_evs[0].event_timestamp,
        last_seen=sorted_evs[-1].event_timestamp,
        is_simulated=True,
    )
    for ev, role in events_with_roles:
        IncidentEvent.objects.create(incident=inc, event=ev, role_in_sequence=role, contribution_weight=1.0)

    assessment = RiskEngineService.assess_incident_risk(inc)
    assignments = AwarenessRecommenderService.generate_recommendations_for_incident(inc, assessment)
    return inc, assessment, assignments


def repopulate():
    clear_mock_data()
    dept_map = ensure_foundation()
    now = timezone.now()

    sim_run = SimulationRun.objects.create(
        scenario_name="multi_user_risk_cohort",
        random_seed=42,
        status="COMPLETED",
        description="Clean multi-user dataset across CRITICAL, HIGH, MEDIUM, and LOW risk levels.",
    )

    # 1. CRITICAL USER: alice (Combined 5-stage attack sequence)
    alice, ep_alice = create_user_with_endpoint("alice", "Alice", "Verma", dept_map["ENG"], "ENG-WS-01", "192.168.10.11")
    alice_evs = []
    for i in range(9):
        alice_evs.append((create_event(sim_run, alice, ep_alice, now - timedelta(minutes=24, seconds=-20 * i), EventType.AUTH_FAILURE, EventCategory.AUTHENTICATION, EventSeverity.LOW, rule_id="60122"), "FAILED_AUTH_SERIES"))
    alice_evs.append((create_event(sim_run, alice, ep_alice, now - timedelta(minutes=14), EventType.AUTH_SUCCESS, EventCategory.AUTHENTICATION, EventSeverity.INFO, rule_id="60106"), "SUCCESSFUL_LOGIN"))
    alice_evs.append((create_event(sim_run, alice, ep_alice, now - timedelta(minutes=12), EventType.URL_ACCESS, EventCategory.WEB_BROWSING, EventSeverity.HIGH, url="https://sso-verify.malicious-domain.example.test/payload.zip", normalized_data={"evidence_level": "MALICIOUS_URL_CONFIRMED_BY_SOURCE"}, rule_id="100401"), "SUSPICIOUS_WEB_ACCESS"))
    alice_evs.append((create_event(sim_run, alice, ep_alice, now - timedelta(minutes=11), EventType.NETWORK_FLOW, EventCategory.NETWORK_ACTIVITY, EventSeverity.HIGH, url="https://c2.malicious-domain.example.test:4444", rule_id="100404"), "OUTBOUND_C2_CONNECTION"))
    alice_evs.append((create_event(sim_run, alice, ep_alice, now - timedelta(minutes=10), EventType.FILE_CREATION, EventCategory.FILE_ACTIVITY, EventSeverity.HIGH, file_path="C:\\Users\\alice\\Downloads\\SecurityUpdate_Patch.exe", rule_id="100402"), "SUSPICIOUS_FILE_DOWNLOAD"))
    alice_evs.append((create_event(sim_run, alice, ep_alice, now - timedelta(minutes=9), EventType.PROCESS_CREATION, EventCategory.PROCESS_EXECUTION, EventSeverity.CRITICAL, process_name="cmd.exe /c start SecurityUpdate_Patch.exe", rule_id="100403"), "PROCESS_EXECUTION"))
    alice_evs.append((create_event(sim_run, alice, ep_alice, now - timedelta(minutes=8), EventType.PROCESS_CREATION, EventCategory.PROCESS_EXECUTION, EventSeverity.CRITICAL, process_name="powershell.exe -enc JABjAGwAaQBlAG4AdAA=", rule_id="100405"), "PROCESS_EXECUTION"))
    create_incident_and_assess(
        "INC-2026-0001", "Multi-Stage Credential & Malware Execution Chain",
        "Repeated failed logins followed by successful login, malicious URL access, payload download, and process execution.",
        "RULE_C_AUTH_PLUS_WEB", IncidentSeverity.CRITICAL, IncidentStatus.OPEN, alice, ep_alice, alice_evs
    )

    # 2. HIGH RISK USER: rahul (Suspicious download + PowerShell execution)
    rahul, ep_rahul = create_user_with_endpoint("rahul", "Rahul", "Sharma", dept_map["FIN"], "FIN-WS-02", "192.168.10.12")
    rahul_evs = [
        (create_event(sim_run, rahul, ep_rahul, now - timedelta(minutes=35), EventType.URL_ACCESS, EventCategory.WEB_BROWSING, EventSeverity.HIGH, url="https://invoice-portal.malicious-check.example.test/doc", normalized_data={"evidence_level": "URL_REPUTATION_MATCH"}, rule_id="100201"), "SUSPICIOUS_WEB_ACCESS"),
        (create_event(sim_run, rahul, ep_rahul, now - timedelta(minutes=33), EventType.FILE_CREATION, EventCategory.FILE_ACTIVITY, EventSeverity.HIGH, file_path="C:\\Users\\rahul\\Downloads\\Invoice_Q4.pdf.exe", rule_id="100311"), "SUSPICIOUS_FILE_DOWNLOAD"),
        (create_event(sim_run, rahul, ep_rahul, now - timedelta(minutes=31), EventType.PROCESS_CREATION, EventCategory.PROCESS_EXECUTION, EventSeverity.HIGH, process_name="powershell.exe -ExecutionPolicy Bypass -Command Invoke-WebRequest", rule_id="100312"), "PROCESS_EXECUTION"),
    ]
    _, _, rahul_assigns = create_incident_and_assess(
        "INC-2026-0002", "Suspicious PowerShell Execution After File Download",
        "Executable with double extension downloaded from flagged domain and launched via PowerShell.",
        "RULE_D_PROCESS_AFTER_DOWNLOAD", IncidentSeverity.HIGH, IncidentStatus.INVESTIGATING, rahul, ep_rahul, rahul_evs
    )
    if rahul_assigns:
        rahul_assigns[0].status = AssignmentStatus.IN_PROGRESS
        rahul_assigns[0].save(update_fields=["status"])

    # 3. HIGH RISK USER: priya (Auth anomaly + Malicious URL)
    priya, ep_priya = create_user_with_endpoint("priya", "Priya", "Nair", dept_map["HR"], "HR-WS-03", "192.168.10.13")
    priya_evs = []
    for i in range(4):
        priya_evs.append((create_event(sim_run, priya, ep_priya, now - timedelta(minutes=50 - i), EventType.AUTH_FAILURE, EventCategory.AUTHENTICATION, EventSeverity.LOW, rule_id="60122"), "FAILED_AUTH_SERIES"))
    priya_evs.append((create_event(sim_run, priya, ep_priya, now - timedelta(minutes=45), EventType.AUTH_SUCCESS, EventCategory.AUTHENTICATION, EventSeverity.INFO, rule_id="60106"), "SUCCESSFUL_LOGIN"))
    priya_evs.append((create_event(sim_run, priya, ep_priya, now - timedelta(minutes=43), EventType.URL_ACCESS, EventCategory.WEB_BROWSING, EventSeverity.HIGH, url="https://hr-benefits.malicious-phish.example.test/login", normalized_data={"evidence_level": "MALICIOUS_URL_CONFIRMED_BY_SOURCE"}, rule_id="100401"), "SUSPICIOUS_WEB_ACCESS"))
    create_incident_and_assess(
        "INC-2026-0003", "Credential Stress Followed by Malicious Phishing URL",
        "Four failed logins followed by successful authentication and access to a confirmed phishing test domain.",
        "RULE_C_AUTH_PLUS_WEB", IncidentSeverity.HIGH, IncidentStatus.OPEN, priya, ep_priya, priya_evs
    )

    # 4. MEDIUM RISK USER: bob (5 failed logins -> 1 successful login)
    bob, ep_bob = create_user_with_endpoint("bob", "Bob", "Menon", dept_map["FIN"], "FIN-WS-04", "192.168.10.14")
    bob_evs = []
    for i in range(5):
        bob_evs.append((create_event(sim_run, bob, ep_bob, now - timedelta(minutes=70 - i), EventType.AUTH_FAILURE, EventCategory.AUTHENTICATION, EventSeverity.LOW, rule_id="60122"), "FAILED_AUTH_SERIES"))
    bob_evs.append((create_event(sim_run, bob, ep_bob, now - timedelta(minutes=64), EventType.AUTH_SUCCESS, EventCategory.AUTHENTICATION, EventSeverity.INFO, rule_id="60106"), "TRIGGERING_SUCCESS_LOGIN"))
    create_incident_and_assess(
        "INC-2026-0004", "Successful Login After Repeated Authentication Failures",
        "Five failed login attempts within 5 minutes followed by a successful login.",
        "RULE_B_SUCCESS_AFTER_FAILURES", IncidentSeverity.MEDIUM, IncidentStatus.OPEN, bob, ep_bob, bob_evs
    )

    # 5. MEDIUM RISK USER (Completed Training!): sneha (Repeated failed logins, resolved & passed quiz)
    sneha, ep_sneha = create_user_with_endpoint("sneha", "Sneha", "Kulkarni", dept_map["ENG"], "ENG-WS-05", "192.168.10.15")
    sneha_evs = []
    for i in range(5):
        sneha_evs.append((create_event(sim_run, sneha, ep_sneha, now - timedelta(hours=3, minutes=10 - i), EventType.AUTH_FAILURE, EventCategory.AUTHENTICATION, EventSeverity.LOW, rule_id="60122"), "FAILED_AUTH_SERIES"))
    inc_sneha, _, sneha_assigns = create_incident_and_assess(
        "INC-2026-0005", "Repeated Authentication Failures on Engineering Workstation",
        "User triggered five consecutive authentication failures within five minutes.",
        "RULE_A_FAILED_AUTH", IncidentSeverity.MEDIUM, IncidentStatus.RESOLVED, sneha, ep_sneha, sneha_evs
    )
    inc_sneha.resolved_at = now - timedelta(hours=1)
    inc_sneha.resolution_summary = "User confirmed password typo and completed MFA awareness training."
    inc_sneha.save(update_fields=["resolved_at", "resolution_summary"])
    for a in sneha_assigns:
        quiz = a.content.quizzes.first()
        if quiz:
            QuizAttempt.objects.create(
                user=sneha, quiz=quiz, assignment=a, score=100.0, passed=True,
                total_questions=quiz.questions.count(), correct_answers_count=quiz.questions.count()
            )
        a.status = AssignmentStatus.COMPLETED
        a.completed_at = now - timedelta(minutes=45)
        a.save(update_fields=["status", "completed_at"])

    # 6. LOW RISK USER: david (Off-hours login context only)
    david, ep_david = create_user_with_endpoint("david", "David", "Joseph", dept_map["CTI"], "CTI-WS-06", "192.168.10.16")
    off_hour_ts = (now - timedelta(hours=4)).replace(hour=2, minute=15, second=0, microsecond=0)
    david_evs = [
        (create_event(sim_run, david, ep_david, off_hour_ts, EventType.AUTH_SUCCESS, EventCategory.AUTHENTICATION, EventSeverity.INFO, rule_id="60106"), "OFF_HOURS_AUTH_SUCCESS")
    ]
    inc_david, _, david_assigns = create_incident_and_assess(
        "INC-2026-0006", "Off-Hours Authentication Context",
        "Successful login outside normal business hours (02:15 UTC). Low contextual risk.",
        "RULE_F_UNUSUAL_LOGIN_CONTEXT", IncidentSeverity.LOW, IncidentStatus.RESOLVED, david, ep_david, david_evs
    )
    inc_david.resolved_at = now - timedelta(hours=1)
    inc_david.save(update_fields=["resolved_at"])
    for a in david_assigns:
        quiz = a.content.quizzes.first()
        if quiz:
            QuizAttempt.objects.create(
                user=david, quiz=quiz, assignment=a, score=100.0, passed=True,
                total_questions=quiz.questions.count(), correct_answers_count=quiz.questions.count()
            )
        a.status = AssignmentStatus.COMPLETED
        a.completed_at = now - timedelta(minutes=30)
        a.save(update_fields=["status", "completed_at"])

    # 7. LOW RISK (0.0) USER: meera (Normal activity + completed proactive training)
    meera, ep_meera = create_user_with_endpoint("meera", "Meera", "Patel", dept_map["HR"], "HR-WS-07", "192.168.10.17")
    create_event(sim_run, meera, ep_meera, now - timedelta(hours=2), EventType.AUTH_SUCCESS, EventCategory.AUTHENTICATION, EventSeverity.INFO)
    create_event(sim_run, meera, ep_meera, now - timedelta(hours=1, minutes=50), EventType.PROCESS_CREATION, EventCategory.PROCESS_EXECUTION, EventSeverity.INFO, process_name="winword.exe")
    phish_mod = AwarenessContent.objects.first()
    if phish_mod:
        a_meera = AwarenessAssignment.objects.create(
            user=meera, content=phish_mod,
            assignment_reason="Proactive quarterly phishing awareness.",
            status=AssignmentStatus.COMPLETED, completed_at=now - timedelta(hours=1)
        )
        q_meera = phish_mod.quizzes.first()
        if q_meera:
            QuizAttempt.objects.create(
                user=meera, quiz=q_meera, assignment=a_meera, score=100.0, passed=True,
                total_questions=q_meera.questions.count(), correct_answers_count=q_meera.questions.count()
            )

    # 8. LOW RISK (0.0) USER: karthik (Normal activity only)
    karthik, ep_karthik = create_user_with_endpoint("karthik", "Karthik", "Rao", dept_map["ENG"], "ENG-WS-08", "192.168.10.18")
    create_event(sim_run, karthik, ep_karthik, now - timedelta(hours=1), EventType.AUTH_SUCCESS, EventCategory.AUTHENTICATION, EventSeverity.INFO)
    create_event(sim_run, karthik, ep_karthik, now - timedelta(minutes=50), EventType.NETWORK_FLOW, EventCategory.NETWORK_ACTIVITY, EventSeverity.INFO, url="https://portal.office.com")

    # Rebuild factors for live incidents and keep exactly one (latest) assessment per incident
    for inc in SecurityIncident.objects.filter(is_simulated=False):
        if not inc.risk_factors.exists():
            RiskEngineService.assess_incident_risk(inc)
    for inc in SecurityIncident.objects.all():
        for old in list(RiskAssessment.objects.filter(incident=inc).order_by('-assessed_at'))[1:]:
            old.delete()

    sim_run.generated_event_count = SecurityEvent.objects.filter(simulation_run=sim_run).count()
    sim_run.completed_at = timezone.now()
    sim_run.save(update_fields=["generated_event_count", "completed_at"])

    print("\n[+] Clean Multi-User Risk Cohort Populated:")
    for uname in ["alice", "rahul", "priya", "bob", "sneha", "david", "meera", "karthik"]:
        u = User.objects.get(username=uname)
        ra = RiskAssessment.objects.filter(user=u).order_by("-assessed_at").first()
        inc = SecurityIncident.objects.filter(user=u).first()
        score = ra.risk_score if ra else 0.0
        level = ra.risk_level if ra else "LOW"
        inc_score = inc.risk_score if inc else 0.0
        print(f"  - {uname:<10} | Assessment: {score:5.1f} ({level:<8}) | Incident: {inc_score:5.1f}")


if __name__ == "__main__":
    repopulate()
