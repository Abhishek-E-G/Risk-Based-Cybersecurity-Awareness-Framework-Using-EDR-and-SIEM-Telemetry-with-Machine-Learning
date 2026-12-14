import uuid
from django.db import models
from django.conf import settings
from django.utils import timezone
from awareness.models import AwarenessContent, AwarenessAssignment

class Quiz(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    content = models.ForeignKey(
        AwarenessContent,
        on_delete=models.CASCADE,
        related_name='quizzes'
    )
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True, default='')
    passing_score = models.FloatField(default=70.0, help_text="Minimum percentage required to pass")
    max_attempts = models.IntegerField(default=5)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['title']
        verbose_name_plural = 'Quizzes'

    def __str__(self):
        return f"Quiz: {self.title} ({self.content.title})"


class Question(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    quiz = models.ForeignKey(
        Quiz,
        on_delete=models.CASCADE,
        related_name='questions'
    )
    question_text = models.TextField()
    explanation = models.TextField(help_text="Detailed explanation of the correct answer shown after submission")
    order = models.IntegerField(default=0)

    class Meta:
        ordering = ['order', 'id']

    def __str__(self):
        return f"Q: {self.question_text[:60]}..."


class AnswerOption(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    question = models.ForeignKey(
        Question,
        on_delete=models.CASCADE,
        related_name='options'
    )
    option_text = models.CharField(max_length=512)
    is_correct = models.BooleanField(default=False)

    def __str__(self):
        flag = " [CORRECT]" if self.is_correct else ""
        return f"{self.option_text[:50]}{flag}"


class QuizAttempt(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='quiz_attempts'
    )
    quiz = models.ForeignKey(
        Quiz,
        on_delete=models.CASCADE,
        related_name='attempts'
    )
    assignment = models.ForeignKey(
        AwarenessAssignment,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='quiz_attempts'
    )
    score = models.FloatField(help_text="Percentage score achieved (0-100)")
    passed = models.BooleanField(default=False)
    total_questions = models.IntegerField()
    correct_answers_count = models.IntegerField()
    answers_submitted = models.JSONField(default=dict, blank=True)
    attempted_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ['-attempted_at']

    def __str__(self):
        status = "PASSED" if self.passed else "FAILED"
        return f"{self.user.username} | {self.quiz.title} | {self.score:.1f}% [{status}]"

