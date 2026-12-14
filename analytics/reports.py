import csv
from django.http import HttpResponse
from telemetry.models import SecurityEvent
from incidents.models import SecurityIncident
from risk_engine.models import RiskAssessment
from training.models import QuizAttempt

class ReportGenerator:
    """Generates sanitized CSV export datasets for operational auditing and academic research."""

    @classmethod
    def export_events_csv(cls, mode: str = '') -> HttpResponse:
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="security_events_report.csv"'
        writer = csv.writer(response)
        writer.writerow([
            'Timestamp', 'Source_Type', 'Event_Type', 'Category', 'Severity',
            'Username', 'Endpoint_Hostname', 'Process_Name', 'URL', 'Is_Simulated'
        ])
        qs = SecurityEvent.objects.select_related('endpoint').all().order_by('-event_timestamp')
        if mode == 'live':
            qs = qs.filter(is_simulated=False)
        elif mode == 'simulated':
            qs = qs.filter(is_simulated=True)

        for e in qs[:5000]:
            writer.writerow([
                e.event_timestamp.isoformat(),
                e.source_type,
                e.event_type,
                e.event_category,
                e.severity,
                e.username or 'N/A',
                e.endpoint.hostname if e.endpoint else 'N/A',
                e.process_name or '',
                e.url or '',
                e.is_simulated
            ])
        return response

    @classmethod
    def export_incidents_csv(cls, mode: str = '') -> HttpResponse:
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="security_incidents_report.csv"'
        writer = csv.writer(response)
        writer.writerow([
            'Incident_Key', 'Title', 'Severity', 'Status', 'Correlation_Rule',
            'Attributed_User', 'Endpoint', 'Risk_Score', 'Rule_Score', 'ML_Anomaly_Score',
            'First_Seen', 'Last_Seen', 'Is_Simulated'
        ])
        qs = SecurityIncident.objects.select_related('user', 'endpoint').all().order_by('-last_seen')
        if mode == 'live':
            qs = qs.filter(is_simulated=False)
        elif mode == 'simulated':
            qs = qs.filter(is_simulated=True)

        for inc in qs:
            writer.writerow([
                inc.incident_key,
                inc.title,
                inc.severity,
                inc.status,
                inc.correlation_rule,
                inc.user.username if inc.user else 'Unassigned',
                inc.endpoint.hostname if inc.endpoint else 'Unassigned',
                inc.risk_score,
                inc.rule_score,
                inc.ml_anomaly_score or 'N/A',
                inc.first_seen.isoformat(),
                inc.last_seen.isoformat(),
                inc.is_simulated
            ])
        return response

    @classmethod
    def export_risk_assessments_csv(cls) -> HttpResponse:
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="risk_assessments_report.csv"'
        writer = csv.writer(response)
        writer.writerow([
            'Assessed_At', 'Target_User', 'Target_Endpoint', 'Risk_Score', 'Risk_Level',
            'Rule_Score', 'ML_Score', 'Method', 'Model_Version', 'Explanation'
        ])
        qs = RiskAssessment.objects.select_related('user', 'endpoint').all().order_by('-assessed_at')
        for r in qs[:5000]:
            writer.writerow([
                r.assessed_at.isoformat(),
                r.user.username if r.user else 'N/A',
                r.endpoint.hostname if r.endpoint else 'N/A',
                r.risk_score,
                r.risk_level,
                r.rule_score,
                r.ml_anomaly_score or 'N/A',
                r.assessment_method,
                r.model_version or 'N/A',
                r.explanation.replace('\n', ' ')
            ])
        return response

    @classmethod
    def export_awareness_outcomes_csv(cls) -> HttpResponse:
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="awareness_learning_outcomes.csv"'
        writer = csv.writer(response)
        writer.writerow([
            'Attempted_At', 'User', 'Quiz_Title', 'Score_Percent', 'Passed',
            'Total_Questions', 'Correct_Answers'
        ])
        qs = QuizAttempt.objects.select_related('user', 'quiz').all().order_by('-attempted_at')
        for a in qs[:5000]:
            writer.writerow([
                a.attempted_at.isoformat(),
                a.user.username,
                a.quiz.title,
                a.score,
                a.passed,
                a.total_questions,
                a.correct_answers_count
            ])
        return response

