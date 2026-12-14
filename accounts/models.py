import uuid
from django.db import models
from django.contrib.auth.models import AbstractUser

class Department(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120, unique=True)
    code = models.CharField(max_length=30, unique=True)
    description = models.TextField(blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['name']
        verbose_name = 'Department'
        verbose_name_plural = 'Departments'

    def __str__(self):
        return f"{self.name} ({self.code})"


class UserRole(models.TextChoices):
    SUPER_ADMIN = 'SUPER_ADMIN', 'Super Administrator'
    SECURITY_ADMIN = 'SECURITY_ADMIN', 'Security Administrator'
    SECURITY_ANALYST = 'SECURITY_ANALYST', 'Security Analyst'
    NORMAL_USER = 'NORMAL_USER', 'Normal Monitored User'


class User(AbstractUser):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    role = models.CharField(
        max_length=32,
        choices=UserRole.choices,
        default=UserRole.NORMAL_USER,
        help_text="Role determining security clearance and permissions within the platform"
    )
    department = models.ForeignKey(
        Department,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='members',
        help_text="Organizational department the user belongs to"
    )

    class Meta:
        ordering = ['username']
        verbose_name = 'User'
        verbose_name_plural = 'Users'

    def __str__(self):
        return f"{self.username} [{self.get_role_display()}]"

    @property
    def is_super_admin(self) -> bool:
        return self.role == UserRole.SUPER_ADMIN or self.is_superuser

    @property
    def is_security_admin(self) -> bool:
        return self.role in (UserRole.SECURITY_ADMIN, UserRole.SUPER_ADMIN) or self.is_superuser

    @property
    def is_security_analyst(self) -> bool:
        return self.role in (UserRole.SECURITY_ANALYST, UserRole.SECURITY_ADMIN, UserRole.SUPER_ADMIN) or self.is_superuser

    @property
    def is_security_staff(self) -> bool:
        return self.is_security_analyst

    @property
    def is_normal_user(self) -> bool:
        return self.role == UserRole.NORMAL_USER

