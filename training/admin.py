from django.contrib import admin
from .models import Quiz, Question, AnswerOption, QuizAttempt

class AnswerOptionInline(admin.TabularInline):
    model = AnswerOption
    extra = 3

class QuestionInline(admin.StackedInline):
    model = Question
    extra = 1

@admin.register(Quiz)
class QuizAdmin(admin.ModelAdmin):
    list_display = ('title', 'content', 'passing_score', 'max_attempts', 'is_active')
    list_filter = ('is_active',)
    search_fields = ('title', 'content__title')


@admin.register(Question)
class QuestionAdmin(admin.ModelAdmin):
    list_display = ('question_text', 'quiz', 'order')
    inlines = [AnswerOptionInline]


@admin.register(QuizAttempt)
class QuizAttemptAdmin(admin.ModelAdmin):
    list_display = ('user', 'quiz', 'score', 'passed', 'total_questions', 'attempted_at')
    list_filter = ('passed', 'attempted_at')
    search_fields = ('user__username', 'quiz__title')

