import os
import sys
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
from integrations.models import IntegrationConfiguration, IntegrationType, ConnectionStatus
from correlation.views import _seed_default_rules
from awareness.services.recommender import AwarenessRecommenderService
from awareness.models import AwarenessContent
from training.models import Quiz
from training.views import seed_sample_questions_for_quiz
from ml_engine.services.training_pipeline import MLTrainingPipeline

User = get_user_model()

def seed():
    print("[*] Seeding Organizational Departments...")
    depts = [
        ('Security Operations Center', 'SOC', 'Primary 24/7 security monitoring team'),
        ('Threat Intelligence', 'CTI', 'Adversary analysis and detection engineering'),
        ('Software Engineering', 'ENG', 'Product development and cloud infrastructure'),
        ('Human Resources', 'HR', 'People operations and onboarding'),
        ('Finance & Accounting', 'FIN', 'Corporate billing and payroll'),
    ]
    dept_objs = {}
    for name, code, desc in depts:
        d, _ = Department.objects.get_or_create(code=code, defaults={'name': name, 'description': desc})
        dept_objs[code] = d

    print("[*] Seeding Standard Users with Role-Based Access...")
    users_data = [
        ('admin', 'admin@enterprise.local', 'AdminPassword123!', UserRole.SUPER_ADMIN, dept_objs['SOC'], True, True),
        ('sec_admin', 'secadmin@enterprise.local', 'SecAdminPassword123!', UserRole.SECURITY_ADMIN, dept_objs['SOC'], True, False),
        ('sec_analyst', 'analyst@enterprise.local', 'AnalystPassword123!', UserRole.SECURITY_ANALYST, dept_objs['SOC'], True, False),
        ('alice', 'alice@enterprise.local', 'UserPassword123!', UserRole.NORMAL_USER, dept_objs['ENG'], False, False),
        ('bob', 'bob@enterprise.local', 'UserPassword123!', UserRole.NORMAL_USER, dept_objs['FIN'], False, False),
    ]

    for uname, email, pwd, role, dept, is_staff, is_super in users_data:
        user = User.objects.filter(username=uname).first()
        if not user:
            user = User.objects.create_user(
                username=uname,
                email=email,
                password=pwd,
                role=role,
                department=dept,
                is_staff=is_staff,
                is_superuser=is_super
            )
            print(f"  [+] Created user: {uname} ({role})")
        else:
            user.role = role
            user.department = dept
            user.set_password(pwd)
            user.is_staff = is_staff
            user.is_superuser = is_super
            user.save()
            print(f"  [+] Updated user: {uname} ({role})")

    print("[*] Seeding Monitored Workstations...")
    alice = User.objects.get(username='alice')
    bob = User.objects.get(username='bob')

    endpoints_data = [
        ('SEC-LAB-WS01', 'wazuh-agent-001', 'Windows 11 Enterprise (23H2)', '192.168.10.15', alice, TelemetrySource.WAZUH_AGENT),
        ('ENG-DEV-WS02', 'wazuh-agent-002', 'Windows 10 Enterprise (22H2)', '192.168.10.22', bob, TelemetrySource.WAZUH_AGENT),
        ('FIN-LAPTOP-WS03', 'wazuh-agent-003', 'Windows 11 Enterprise (23H2)', '192.168.10.45', None, TelemetrySource.SYSMON),
    ]

    for host, ag_id, os_name, ip, user, src in endpoints_data:
        Endpoint.objects.get_or_create(
            agent_id=ag_id,
            defaults={
                'hostname': host,
                'operating_system': os_name,
                'ip_address': ip,
                'assigned_user': user,
                'status': EndpointStatus.ACTIVE,
                'telemetry_source': src,
                'last_seen': timezone.now()
            }
        )

    print("[*] Seeding SIEM / Wazuh Integration Configuration...")
    IntegrationConfiguration.objects.get_or_create(
        display_name='Primary Wazuh Manager Cluster',
        defaults={
            'integration_type': IntegrationType.WAZUH_API,
            'endpoint_url': 'https://127.0.0.1:55000',
            'authentication_reference': 'ENV_WAZUH_CREDENTIALS',
            'verify_ssl': False,
            'enabled': True,
            'connection_status': ConnectionStatus.CONNECTED,
            'last_successful_sync': timezone.now(),
        }
    )

    print("[*] Seeding Correlation Rules A through G...")
    _seed_default_rules()

    print("[*] Seeding Awareness Curriculum & Knowledge Quizzes...")
    AwarenessRecommenderService.seed_initial_awareness_curriculum()

    for content in AwarenessContent.objects.all():
        quiz, _ = Quiz.objects.get_or_create(
            content=content,
            defaults={
                'title': f"{content.title} Assessment Quiz",
                'description': f"Evaluate your mastery of key defense principles in {content.title}.",
                'passing_score': 70.0,
                'max_attempts': 5,
                'is_active': True
            }
        )
        if not quiz.questions.exists():
            seed_sample_questions_for_quiz(quiz)

    print("[*] Training and Activating Isolation Forest Model v1.0.0...")
    model_ver = MLTrainingPipeline.train_model(version_str="1.0.0", random_seed=42)
    print(f"  [+] Active Model: {model_ver.model_name} (F1 evaluated and saved)")

    print("[+] Framework Database and Initial Data Seeding Complete!")

if __name__ == '__main__':
    seed()
