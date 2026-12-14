from django.test import TestCase, Client
from django.urls import reverse
from django.contrib.auth import get_user_model
from awareness.models import AwarenessCategory, AwarenessContent, AwarenessAssignment, AssignmentStatus
from training.models import Quiz, Question, AnswerOption, QuizAttempt

User = get_user_model()

class AwarenessAndQuizTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(username='quiz_taker', password='Password123!')
        self.cat = AwarenessCategory.objects.create(name='Phishing Defense', slug='phishing-defense')
        self.content = AwarenessContent.objects.create(
            title='Spear-Phishing Awareness',
            category=self.cat,
            summary='Summary text',
            learning_objectives='Objectives text',
            content_body='Body educational text',
            recommended_actions='Actions text',
            estimated_duration=10
        )
        self.assignment = AwarenessAssignment.objects.create(
            user=self.user,
            content=self.content,
            assignment_reason='Test triggering',
            status=AssignmentStatus.ASSIGNED
        )
        self.quiz = Quiz.objects.create(
            content=self.content,
            title='Spear-Phishing Quiz',
            passing_score=70.0
        )
        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='What is a deceptive URL indicator?',
            explanation='Lookalike domains indicate spoofing.',
            order=1
        )
        self.opt_correct = AnswerOption.objects.create(question=self.q1, option_text='Mismatched root domain', is_correct=True)
        self.opt_wrong = AnswerOption.objects.create(question=self.q1, option_text='Valid TLS padlock', is_correct=False)

    def test_quiz_submission_and_completion(self):
        self.client.login(username='quiz_taker', password='Password123!')

        # Submit correct answer
        post_data = {
            f"question_{self.q1.id}": str(self.opt_correct.id)
        }
        res = self.client.post(reverse('training:quiz_take', kwargs={'pk': self.quiz.pk}), data=post_data)
        self.assertEqual(res.status_code, 302)

        # Check QuizAttempt created
        attempt = QuizAttempt.objects.filter(user=self.user, quiz=self.quiz).first()
        self.assertIsNotNone(attempt)
        self.assertEqual(attempt.score, 100.0)
        self.assertTrue(attempt.passed)

        # Verify linked AwarenessAssignment was automatically marked COMPLETED
        self.assignment.refresh_from_db()
        self.assertEqual(self.assignment.status, AssignmentStatus.COMPLETED)
        self.assertIsNotNone(self.assignment.completed_at)

    def test_proactive_awareness_assignment_and_permissions(self):
        low_risk_user = User.objects.create_user(username='proactive_user', password='Password123!', role='NORMAL_USER')
        sec_admin = User.objects.create_user(username='proactive_admin', password='Password123!', role='SECURITY_ADMIN', is_staff=True)

        # Normal user cannot access proactive assignment view
        self.client.login(username='proactive_user', password='Password123!')
        res_denied = self.client.get(reverse('awareness:assign'))
        self.assertEqual(res_denied.status_code, 403)

        # Security Admin assigns training proactively before any incident occurs
        self.client.login(username='proactive_admin', password='Password123!')
        res_ok = self.client.post(reverse('awareness:assign'), data={
            'user': str(low_risk_user.pk),
            'content': str(self.content.pk),
            'assignment_reason': 'Preventive phishing awareness before high risk',
            'due_days': 7,
        })
        self.assertEqual(res_ok.status_code, 302)
        self.assertTrue(
            AwarenessAssignment.objects.filter(
                user=low_risk_user,
                content=self.content,
                triggering_incident__isnull=True,
                status=AssignmentStatus.ASSIGNED
            ).exists()
        )

    def test_create_awareness_module_with_custom_questions(self):
        sec_admin = User.objects.create_user(username='author_admin', password='Password123!', role='SECURITY_ADMIN', is_staff=True)
        self.client.login(username='author_admin', password='Password123!')

        res = self.client.post(reverse('awareness:create_module'), data={
            'title': 'USB Drop & Social Engineering Defense',
            'category': str(self.cat.pk),
            'difficulty_level': 'INTERMEDIATE',
            'estimated_duration': 15,
            'passing_score': 70.0,
            'summary': 'How to handle unknown USB drives.',
            'learning_objectives': 'Never plug in unknown USB media.',
            'content_body': 'Detailed guidance on physical media threats.',
            'recommended_actions': 'Hand unknown USB devices to SOC.',
            'q_text': ['What should you do if you find an unlabeled USB drive in the parking lot?'],
            'opt_a': ['Plug it into your work laptop to find the owner'],
            'opt_b': ['Hand it over to Security Operations without plugging it in'],
            'opt_c': ['Format it on your home PC'],
            'opt_d': ['Ignore it on the floor'],
            'correct_opt': ['B'],
            'q_explanation': ['Unknown USB drives can contain BadUSB or autorun malware payloads.'],
        })
        self.assertEqual(res.status_code, 302)

        created_content = AwarenessContent.objects.filter(title='USB Drop & Social Engineering Defense').first()
        self.assertIsNotNone(created_content)
        created_quiz = Quiz.objects.filter(content=created_content).first()
        self.assertIsNotNone(created_quiz)
        self.assertEqual(created_quiz.questions.count(), 1)
        q = created_quiz.questions.first()
        self.assertEqual(q.options.count(), 4)
        self.assertEqual(q.options.filter(is_correct=True).first().option_text, 'Hand it over to Security Operations without plugging it in')

    def test_edit_and_delete_awareness_module_crud(self):
        sec_admin = User.objects.create_user(username='crud_admin', password='Password123!', role='SECURITY_ADMIN', is_staff=True)
        self.client.login(username='crud_admin', password='Password123!')

        # Edit existing module
        edit_res = self.client.post(reverse('awareness:edit_module', kwargs={'pk': self.content.pk}), data={
            'title': 'Updated Spear-Phishing Awareness',
            'category': str(self.cat.pk),
            'difficulty_level': 'ADVANCED',
            'estimated_duration': 20,
            'passing_score': 80.0,
            'summary': 'Updated summary',
            'learning_objectives': 'Updated objectives',
            'content_body': 'Updated body text',
            'recommended_actions': 'Updated actions',
            'published': True,
            'q_text': ['Updated custom question?'],
            'opt_a': ['Choice 1'],
            'opt_b': ['Choice 2'],
            'opt_c': ['Choice 3'],
            'opt_d': ['Choice 4'],
            'correct_opt': ['C'],
            'q_explanation': ['Choice 3 is correct.'],
        })
        self.assertEqual(edit_res.status_code, 302)
        self.content.refresh_from_db()
        self.assertEqual(self.content.title, 'Updated Spear-Phishing Awareness')
        self.quiz.refresh_from_db()
        self.assertEqual(self.quiz.passing_score, 80.0)
        self.assertEqual(self.quiz.questions.first().question_text, 'Updated custom question?')

        # Delete module
        del_res = self.client.post(reverse('awareness:delete_module', kwargs={'pk': self.content.pk}))
        self.assertEqual(del_res.status_code, 302)
        self.assertFalse(AwarenessContent.objects.filter(pk=self.content.pk).exists())

    def test_awareness_category_crud(self):
        sec_admin = User.objects.create_user(username='cat_admin', password='Password123!', role='SECURITY_ADMIN', is_staff=True)
        self.client.login(username='cat_admin', password='Password123!')

        # Create category (auto-generates slug)
        create_res = self.client.post(reverse('awareness:category_create'), data={
            'name': 'Cloud Security Hygiene',
            'slug': '',
            'description': 'Securing cloud consoles and API keys.',
            'enabled': True,
        })
        self.assertEqual(create_res.status_code, 302)
        cat = AwarenessCategory.objects.filter(slug='cloud-security-hygiene').first()
        self.assertIsNotNone(cat)

        # Edit category
        edit_res = self.client.post(reverse('awareness:category_edit', kwargs={'pk': cat.pk}), data={
            'name': 'Cloud & API Security',
            'slug': 'cloud-api-security',
            'description': 'Updated description.',
            'enabled': True,
        })
        self.assertEqual(edit_res.status_code, 302)
        cat.refresh_from_db()
        self.assertEqual(cat.name, 'Cloud & API Security')
        self.assertEqual(cat.slug, 'cloud-api-security')

        # Delete category
        del_res = self.client.post(reverse('awareness:category_delete', kwargs={'pk': cat.pk}))
        self.assertEqual(del_res.status_code, 302)
        self.assertFalse(AwarenessCategory.objects.filter(pk=cat.pk).exists())





