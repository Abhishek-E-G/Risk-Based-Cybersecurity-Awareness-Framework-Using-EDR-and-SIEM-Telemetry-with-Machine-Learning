import logging
from datetime import timedelta
from typing import List, Optional
from django.utils import timezone
from incidents.models import SecurityIncident
from risk_engine.models import RiskAssessment
from awareness.models import AwarenessCategory, AwarenessContent, AwarenessAssignment, AssignmentStatus

logger = logging.getLogger(__name__)

FACTOR_CATEGORY_MAPPING = {
    'FAILED_AUTH_SEQUENCE': ['authentication-security', 'mfa'],
    'AUTH_SUCCESS_AFTER_FAILS': ['authentication-security', 'mfa'],
    'MALICIOUS_URL_CONFIRMED': ['phishing-social-engineering', 'safe-browsing'],
    'SUSPICIOUS_URL_ACCESS': ['safe-browsing', 'phishing-social-engineering'],
    'SUSPICIOUS_FILE_DOWNLOAD': ['malware-prevention'],
    'SUSPICIOUS_PROCESS_EXECUTION': ['malware-prevention'],
    'CONFIRMED_MALWARE_DETECTION': ['malware-prevention'],
    'UNUSUAL_LOGIN_CONTEXT': ['authentication-security'],
    'REPEATED_SECURITY_INCIDENTS': ['data-protection', 'phishing-social-engineering', 'authentication-security'],
}

class AwarenessRecommenderService:
    """
    Intelligent recommendation engine mapping detected telemetry risk patterns
    to targeted cybersecurity awareness modules.
    """

    @classmethod
    def generate_recommendations_for_incident(
        cls,
        incident: SecurityIncident,
        assessment: Optional[RiskAssessment] = None
    ) -> List[AwarenessAssignment]:
        """
        Maps incident risk factors to awareness modules and assigns them to the user.
        """
        user = incident.user
        if not user:
            # Cannot assign to unidentified user
            return []

        # Make sure curriculum is seeded
        if not AwarenessCategory.objects.exists():
            cls.seed_initial_awareness_curriculum()

        factors = incident.risk_factors.all()
        target_slugs = set()
        for f in factors:
            slugs = FACTOR_CATEGORY_MAPPING.get(f.factor_code, ['phishing-social-engineering'])
            target_slugs.update(slugs)

        if not target_slugs:
            target_slugs.add('safe-browsing')

        matched_contents = AwarenessContent.objects.filter(
            category__slug__in=target_slugs,
            published=True
        )

        assignments = []
        due_date = timezone.now() + timedelta(days=7)

        for content in matched_contents[:2]: # Assign top 2 most relevant modules
            # Check if user already has an active or recent assignment
            existing = AwarenessAssignment.objects.filter(
                user=user,
                content=content,
                status__in=[AssignmentStatus.ASSIGNED, AssignmentStatus.IN_PROGRESS]
            ).first()

            if not existing:
                reason = f"Assigned automatically following security incident {incident.incident_key} ({incident.title}). " \
                         f"Risk Score: {incident.risk_score}/100. Behavioral risk factors identified: " + \
                         ", ".join([f.factor_name for f in factors])

                assignment = AwarenessAssignment.objects.create(
                    user=user,
                    content=content,
                    triggering_incident=incident,
                    triggering_risk_assessment=assessment,
                    assignment_reason=reason,
                    status=AssignmentStatus.ASSIGNED,
                    due_at=due_date
                )
                assignments.append(assignment)

        return assignments

    @classmethod
    def seed_initial_awareness_curriculum(cls):
        """Seeds comprehensive, educational awareness categories and modules."""
        categories_data = [
            ('phishing-social-engineering', 'Phishing & Social Engineering', 'Techniques for identifying deceptive communications, spear-phishing, and social engineering manipulations.'),
            ('safe-browsing', 'Safe Browsing & URL Inspection', 'Best practices for web navigation, identifying malicious domains, domain lookalike attacks, and secure HTTPS validation.'),
            ('authentication-security', 'Authentication Security & Credential Hygiene', 'Guidelines on password creation, password managers, avoiding credential stuffing, and session termination.'),
            ('mfa', 'Multi-Factor Authentication (MFA)', 'Understanding MFA mechanisms, push notification fatigue attacks, and defending against MFA prompt bombing.'),
            ('malware-prevention', 'Malware Prevention & Download Safety', 'Recognizing unsafe file downloads, anomalous executables, macro threats, and sandbox handling.'),
            ('removable-media', 'Removable Media & Physical Device Security', 'Risks associated with untrusted USB devices, BadUSB attacks, and hardware physical security.'),
            ('data-protection', 'Data Protection & Insider Risk Awareness', 'Preventing accidental data exfiltration, classified asset handling, and organizational reporting workflows.'),
        ]

        cats = {}
        for slug, name, desc in categories_data:
            cat, _ = AwarenessCategory.objects.get_or_create(
                slug=slug,
                defaults={'name': name, 'description': desc, 'enabled': True}
            )
            cats[slug] = cat

        modules_data = [
            (
                'Recognizing Modern Spear-Phishing & Deceptive URLs',
                'phishing-social-engineering',
                'Learn how threat actors disguise hyperlinks and leverage social engineering to harvest enterprise credentials.',
                '1. Identify homograph attacks and subtle URL spoofing.\n2. Verify unexpected password-reset and urgent invoice requests.\n3. Report suspicious emails using SOC reporting mechanisms.',
                """### Understanding Deceptive Communications

Modern cyberattacks rarely rely on obvious, generic spam. Instead, adversaries conduct reconnaissance to craft highly targeted spear-phishing messages that impersonate department heads, IT support technicians, or software service providers.

#### Key Indicators of Phishing:
- **Urgency and Coercion**: Demands for immediate credential verification under threat of account suspension.
- **Mismatched Domains**: Sender display name shows 'IT Support' while the underlying email address originates from an external domain.
- **Deceptive Hyperlinks**: Hovering over hyperlinks reveals a destination that differs entirely from the visible anchor text.

#### Technical Defense:
Always inspect the Top-Level Domain (TLD) and domain root. A URL such as `https://portal-sso.company.com.attacker.test/login` is hosted on `attacker.test`, not on `company.com`.""",
                'Hover over links before clicking. Do not enter credentials on unverified third-party pages. Immediately notify the Security Operations Center (SOC).',
                'BEGINNER',
                12
            ),
            (
                'Credential Hygiene, Brute-Force Defense, & MFA Fatigue',
                'authentication-security',
                'Understand how credential stuffing attacks occur, why failed login spikes trigger alerts, and how to respond to unauthorized push prompts.',
                '1. Understand why password re-use across corporate and personal accounts endangers the enterprise.\n2. Learn how brute force and dictionary sprays work.\n3. Defend against MFA fatigue and prompt bombing.',
                """### The Mechanics of Credential Attacks

Adversaries continuously test credential dumps recovered from public data breaches against corporate single sign-on (SSO) portals. When an automated script or attacker attempts multiple incorrect passwords, our EDR and SIEM sensors detect a high-density authentication failure cluster.

#### MFA Prompt Bombing (Fatigue Attacks):
If an attacker discovers your password, they may trigger repeated Push Notifications to your mobile authenticator app at late hours, hoping you will approve the prompt to silence the phone.

#### Correct Response Protocol:
- **Never click 'Approve'** on an unexpected MFA notification.
- Immediately change your corporate password from a trusted endpoint.
- Alert security analysts of suspected credential compromise.""",
                'Use strong, unique passphrases. Enable number-matching MFA where supported. Never accept unsolicited MFA push prompts.',
                'INTERMEDIATE',
                15
            ),
            (
                'Safe File Handling & Preventing Unauthorized Process Execution',
                'malware-prevention',
                'Explore the lifecycle of malicious downloads, malicious macro execution, and command-line child process spawning.',
                '1. Distinguish safe extensions from dangerous double extensions (.pdf.exe).\n2. Understand how legitimate tools (PowerShell, CMD) are weaponized in Living-off-the-Land (LotL) attacks.\n3. Safely handle untrusted archives.',
                """### Download Threats and Endpoint Execution

When a user downloads an untrusted archive or executable from the web, endpoint detection agents monitor the subsequent process execution tree. If a script immediately launches command-line utilities, initiates outbound network callbacks, or drops executable binaries into temporary folders, automated detection rules flag the host for investigation.

#### Dangerous File Types:
- `.exe`, `.scr`, `.bat`, `.cmd`, `.vbs`, `.ps1`
- Office documents containing active macros or XML payloads.
- Compressed archives (`.iso`, `.vhd`, `.zip`) containing embedded shortcuts (`.lnk`).

#### Safe Habits:
Only obtain enterprise software from the approved internal Software Portal or verified vendor repositories. If a download prompts for administrative elevation unexpectedly, cancel immediately.""",
                'Do not bypass browser security warnings. Never enable macros on documents received from outside your organization.',
                'ADVANCED',
                15
            )
        ]

        for title, slug, summary, objectives, body, actions, diff, dur in modules_data:
            cat = cats.get(slug)
            if cat:
                AwarenessContent.objects.get_or_create(
                    title=title,
                    defaults={
                        'category': cat,
                        'summary': summary,
                        'learning_objectives': objectives,
                        'content_body': body,
                        'recommended_actions': actions,
                        'difficulty_level': diff,
                        'estimated_duration': dur,
                        'published': True,
                        'version': '1.0'
                    }
                )

