from datetime import timedelta
from django.test import TestCase, Client
from django.urls import reverse
from django.utils import timezone
from django.contrib.auth import get_user_model
from endpoints.models import Endpoint, EndpointStatus
from telemetry.models import SecurityEvent, EventType, EventCategory, EventSeverity
from correlation.services.engine import CorrelationEngine
from risk_engine.models import RiskAssessment, AssessmentMethod
from awareness.models import AwarenessCategory, AwarenessContent, AwarenessAssignment, AssignmentStatus
from training.models import Quiz, Question, AnswerOption, QuizAttempt
from ml_engine.services.training_pipeline import MLTrainingPipeline

User = get_user_model()

class EndToEndFrameworkWorkflowTests(TestCase):
    def setUp(self):
        self.client = Client()
        # 1. Ensure User and Monitored Endpoint exist
        self.user = User.objects.create_user(username='e2e_student', password='Password123!', role='NORMAL_USER')
        self.admin = User.objects.create_user(username='e2e_admin', password='Password123!', role='SECURITY_ADMIN', is_staff=True)
        self.endpoint = Endpoint.objects.create(
            hostname='E2E-WS01',
            agent_id='e2e-agent-01',
            assigned_user=self.user,
            status=EndpointStatus.ACTIVE
        )

        # 2. Train baseline ML model so hybrid scoring activates
        MLTrainingPipeline.train_model(version_str="e2e_1.0", n_estimators=50, random_seed=42)

        # 3. Seed awareness module and quiz
        self.cat = AwarenessCategory.objects.create(name='Authentication Security', slug='authentication-security')
        self.content = AwarenessContent.objects.create(
            title='MFA & Credential Defense',
            category=self.cat,
            summary='Defense against brute force attacks',
            learning_objectives='Understand authentication bursts',
            content_body='Detailed content body',
            recommended_actions='Change passwords immediately',
            estimated_duration=10
        )
        self.quiz = Quiz.objects.create(
            content=self.content,
            title='Credential Security Quiz',
            passing_score=70.0
        )
        self.question = Question.objects.create(
            quiz=self.quiz,
            question_text='What indicates brute force attacks?',
            explanation='High frequency of failed authentication events in a short window.',
            order=1
        )
        self.correct_opt = AnswerOption.objects.create(question=self.question, option_text='Bursts of failed logins', is_correct=True)
        self.wrong_opt = AnswerOption.objects.create(question=self.question, option_text='Routine clock synchronization', is_correct=False)

    def test_complete_end_to_end_lifecycle(self):
        now = timezone.now()

        # Step 1 & 2: Ingest and Normalize 5 failed auth events
        for i in range(5):
            SecurityEvent.objects.create(
                source_event_id=f"e2e_fail_{i}",
                source_type='SIMULATION',
                event_timestamp=now - timedelta(minutes=3) + timedelta(seconds=i * 15),
                username=self.user.username,
                endpoint=self.endpoint,
                event_type=EventType.AUTH_FAILURE,
                event_category=EventCategory.AUTHENTICATION,
                severity=EventSeverity.LOW,
                is_simulated=True
            )

        # Step 3 & 4: Run Correlation Engine -> Detects Rule A and creates Incident
        incidents = CorrelationEngine.run_correlation(time_window_minutes=60, is_simulated=True)
        self.assertGreaterEqual(len(incidents), 1)
        incident_matches = [inc for inc in incidents if inc.correlation_rule == 'RULE_A_FAILED_AUTH']
        self.assertTrue(len(incident_matches) > 0)
        incident = incident_matches[0]
        self.assertEqual(incident.correlation_rule, 'RULE_A_FAILED_AUTH')

        # Step 5, 6, 7: Risk Calculation with Hybrid ML
        assessment = RiskAssessment.objects.filter(incident=incident).first()
        self.assertIsNotNone(assessment)
        self.assertEqual(assessment.assessment_method, AssessmentMethod.HYBRID)
        self.assertGreater(assessment.risk_score, 0.0)
        self.assertIsNotNone(assessment.ml_anomaly_score)
        self.assertIn("FAILED_AUTH_SEQUENCE", [f.factor_code for f in incident.risk_factors.all()])

        # Step 8 & 9: Awareness Recommendation and Assignment
        assignment = AwarenessAssignment.objects.filter(user=self.user).first()
        self.assertIsNotNone(assignment)
        self.assertEqual(assignment.status, AssignmentStatus.ASSIGNED)
        self.assertIn("Assigned automatically", assignment.assignment_reason)

        # Step 10 & 11: User logs in, completes quiz, and passes
        self.client.login(username='e2e_student', password='Password123!')
        submit_data = {
            f"question_{self.question.id}": str(self.correct_opt.id)
        }
        res = self.client.post(reverse('training:quiz_take', kwargs={'pk': self.quiz.pk}), data=submit_data)
        self.assertEqual(res.status_code, 302)

        # Verify quiz attempt stored and assignment marked COMPLETED
        attempt = QuizAttempt.objects.filter(user=self.user, quiz=self.quiz).first()
        self.assertTrue(attempt.passed)
        self.assertEqual(attempt.score, 100.0)

        assignment.refresh_from_db()
        self.assertEqual(assignment.status, AssignmentStatus.COMPLETED)
        self.assertIsNotNone(assignment.completed_at)

        # Step 12: Admin dashboard metrics reflect incident and completed training
        self.client.login(username='e2e_admin', password='Password123!')
        dash_res = self.client.get(reverse('analytics:admin_dashboard'))
        self.assertEqual(dash_res.status_code, 200)
        self.assertContains(dash_res, "Awareness Completion")
        self.assertContains(dash_res, incident.incident_key)
