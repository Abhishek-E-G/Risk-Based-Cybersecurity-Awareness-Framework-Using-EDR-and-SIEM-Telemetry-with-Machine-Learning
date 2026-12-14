from django.test import TestCase, Client
from django.urls import reverse
from django.contrib.auth import get_user_model
from accounts.models import Department, UserRole

User = get_user_model()

class AuthenticationAndRoleTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.dept = Department.objects.create(name='Security Ops', code='SOC')
        self.admin = User.objects.create_user(
            username='secadmin_test',
            password='TestPassword123!',
            role=UserRole.SECURITY_ADMIN,
            department=self.dept,
            is_staff=True
        )
        self.analyst = User.objects.create_user(
            username='analyst_test',
            password='TestPassword123!',
            role=UserRole.SECURITY_ANALYST,
            department=self.dept,
            is_staff=True
        )
        self.normal_user = User.objects.create_user(
            username='user_test',
            password='TestPassword123!',
            role=UserRole.NORMAL_USER,
            department=self.dept
        )

    def test_user_role_properties(self):
        self.assertTrue(self.admin.is_security_admin)
        self.assertTrue(self.admin.is_security_staff)
        self.assertFalse(self.admin.is_normal_user)

        self.assertFalse(self.analyst.is_security_admin)
        self.assertTrue(self.analyst.is_security_staff)

        self.assertTrue(self.normal_user.is_normal_user)
        self.assertFalse(self.normal_user.is_security_staff)

    def test_role_enforcement_on_admin_dashboard(self):
        # Normal user cannot access SOC Admin dashboard
        self.client.login(username='user_test', password='TestPassword123!')
        res = self.client.get(reverse('analytics:admin_dashboard'))
        self.assertEqual(res.status_code, 403)

        # Analyst cannot access SOC Admin dashboard
        self.client.login(username='analyst_test', password='TestPassword123!')
        res = self.client.get(reverse('analytics:admin_dashboard'))
        self.assertEqual(res.status_code, 403)

        # Security Admin can access
        self.client.login(username='secadmin_test', password='TestPassword123!')
        res = self.client.get(reverse('analytics:admin_dashboard'))
        self.assertEqual(res.status_code, 200)

    def test_analyst_dashboard_access(self):
        # Normal user cannot access Analyst Workbench
        self.client.login(username='user_test', password='TestPassword123!')
        res = self.client.get(reverse('analytics:analyst_dashboard'))
        self.assertEqual(res.status_code, 403)

        # Analyst can access
        self.client.login(username='analyst_test', password='TestPassword123!')
        res = self.client.get(reverse('analytics:analyst_dashboard'))
        self.assertEqual(res.status_code, 200)

