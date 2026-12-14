import uuid
from django.db import models
from django.conf import settings
from incidents.models import SecurityIncident
from risk_engine.models import RiskAssessment

class AssignmentStatus(models.TextChoices):
    ASSIGNED = 'ASSIGNED', 'Assigned'
    IN_PROGRESS = 'IN_PROGRESS', 'In Progress'
    COMPLETED = 'COMPLETED', 'Completed'
    OVERDUE = 'OVERDUE', 'Overdue'


class DifficultyLevel(models.TextChoices):
    BEGINNER = 'BEGINNER', 'Beginner'
    INTERMEDIATE = 'INTERMEDIATE', 'Intermediate'
    ADVANCED = 'ADVANCED', 'Advanced'


class AwarenessCategory(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=150, unique=True)
    slug = models.SlugField(max_length=150, unique=True)
    description = models.TextField()
    enabled = models.BooleanField(default=True)

    class Meta:
        ordering = ['name']
        verbose_name = 'Awareness Category'
        verbose_name_plural = 'Awareness Categories'

    def __str__(self):
        return self.name


class AwarenessContent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    title = models.CharField(max_length=255)
    category = models.ForeignKey(
        AwarenessCategory,
        on_delete=models.CASCADE,
        related_name='contents'
    )
    summary = models.TextField()
    learning_objectives = models.TextField()
    content_body = models.TextField(help_text="Detailed educational courseware content")
    recommended_actions = models.TextField()
    difficulty_level = models.CharField(
        max_length=32,
        choices=DifficultyLevel.choices,
        default=DifficultyLevel.BEGINNER
    )
    estimated_duration = models.IntegerField(default=10, help_text="Duration in minutes")
    published = models.BooleanField(default=True, db_index=True)
    version = models.CharField(max_length=32, default='1.0')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['title']

    def __str__(self):
        return f"{self.title} [{self.category.name}]"


class AwarenessAssignment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='awareness_assignments'
    )
    content = models.ForeignKey(
        AwarenessContent,
        on_delete=models.CASCADE,
        related_name='assignments'
    )
    triggering_incident = models.ForeignKey(
        SecurityIncident,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='awareness_assignments'
    )
    triggering_risk_assessment = models.ForeignKey(
        RiskAssessment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='awareness_assignments'
    )
    assignment_reason = models.TextField()
    status = models.CharField(
        max_length=32,
        choices=AssignmentStatus.choices,
        default=AssignmentStatus.ASSIGNED,
        db_index=True
    )
    assigned_at = models.DateTimeField(auto_now_add=True, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    due_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-assigned_at']
        indexes = [
            models.Index(fields=['user', 'status']),
            models.Index(fields=['content', 'status']),
        ]

    def __str__(self):
        return f"{self.user.username} -> {self.content.title} [{self.get_status_display()}]"

