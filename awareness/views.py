from datetime import timedelta
from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.contrib.auth import get_user_model
from django.contrib import messages
from django.utils import timezone
from django.db import transaction
from accounts.permissions import security_staff_required
from audit.models import AuditLog
from training.models import Quiz, Question, AnswerOption
from .models import AwarenessCategory, AwarenessContent, AwarenessAssignment, AssignmentStatus
from .forms import ProactiveAssignmentForm, AwarenessModuleCreateForm, CustomQuestionForm, AwarenessCategoryForm
from .services.recommender import AwarenessRecommenderService

User = get_user_model()

@login_required
def awareness_dashboard_view(request):
    user = request.user
    # Security staff manage enterprise awareness & completion tracking; normal users view their own assignments
    is_all_view = user.is_security_staff
    status_filter = request.GET.get('status', '')

    if is_all_view:
        assignments = AwarenessAssignment.objects.select_related(
            'user', 'user__department', 'content', 'content__category', 'triggering_incident'
        ).prefetch_related('quiz_attempts').all()
        if status_filter == 'COMPLETED':
            assignments = assignments.filter(status=AssignmentStatus.COMPLETED)
        elif status_filter == 'PENDING':
            assignments = assignments.filter(status__in=[AssignmentStatus.ASSIGNED, AssignmentStatus.IN_PROGRESS, AssignmentStatus.OVERDUE])
    else:
        assignments = AwarenessAssignment.objects.filter(user=user).select_related(
            'content', 'content__category', 'triggering_incident'
        ).prefetch_related('quiz_attempts')

    # Seed curriculum if empty
    if not AwarenessCategory.objects.exists():
        AwarenessRecommenderService.seed_initial_awareness_curriculum()

    categories = AwarenessCategory.objects.filter(enabled=True).prefetch_related('contents')

    return render(request, 'awareness/awareness_dashboard.html', {
        'assignments': assignments,
        'categories': categories,
        'is_all_view': is_all_view,
        'status_filter': status_filter,
    })


@login_required
def content_detail_view(request, pk):
    content = get_object_or_404(AwarenessContent.objects.select_related('category'), pk=pk)

    # Check if user has an assignment for this content and update status to IN_PROGRESS
    assignment = AwarenessAssignment.objects.filter(
        user=request.user,
        content=content,
        status=AssignmentStatus.ASSIGNED
    ).first()
    if assignment:
        assignment.status = AssignmentStatus.IN_PROGRESS
        assignment.save(update_fields=['status'])

    # Find associated quiz if training app is configured
    quiz = getattr(content, 'quizzes', None)
    quiz_obj = content.quizzes.filter(is_active=True).first() if hasattr(content, 'quizzes') else None

    # Security staff can review the quiz questions (with correct answers) for this module
    quiz_questions = []
    if getattr(request.user, 'is_security_staff', False) and quiz_obj:
        quiz_questions = quiz_obj.questions.prefetch_related('options').order_by('order', 'id')

    return render(request, 'awareness/content_detail.html', {
        'content': content,
        'assignment': assignment or AwarenessAssignment.objects.filter(user=request.user, content=content).first(),
        'quiz': quiz_obj,
        'quiz_questions': quiz_questions,
    })


@security_staff_required
def assign_awareness_view(request):
    """Allows Security Admins/Analysts to proactively send awareness training to users."""
    if not AwarenessCategory.objects.exists():
        AwarenessRecommenderService.seed_initial_awareness_curriculum()

    initial = {}
    preselected_user_id = request.GET.get('user')
    if preselected_user_id:
        initial['user'] = preselected_user_id

    if request.method == 'POST':
        form = ProactiveAssignmentForm(request.POST)
        if form.is_valid():
            content = form.cleaned_data['content']
            reason = form.cleaned_data['assignment_reason']
            due_at = timezone.now() + timedelta(days=form.cleaned_data['due_days'])

            if form.cleaned_data['assign_to_all']:
                target_users = list(User.objects.filter(is_active=True, role='NORMAL_USER'))
            else:
                target_users = [form.cleaned_data['user']]

            created_count = 0
            skipped_count = 0
            for target_user in target_users:
                exists = AwarenessAssignment.objects.filter(
                    user=target_user,
                    content=content,
                    status__in=[AssignmentStatus.ASSIGNED, AssignmentStatus.IN_PROGRESS]
                ).exists()
                if exists:
                    skipped_count += 1
                    continue
                AwarenessAssignment.objects.create(
                    user=target_user,
                    content=content,
                    assignment_reason=reason,
                    status=AssignmentStatus.ASSIGNED,
                    due_at=due_at
                )
                created_count += 1

            AuditLog.objects.create(
                user=request.user,
                action='PROACTIVE_AWARENESS_ASSIGNED',
                target_entity=content.title,
                ip_address=request.META.get('REMOTE_ADDR'),
                details={'created_count': created_count, 'skipped_existing': skipped_count}
            )

            messages.success(
                request,
                f"Proactive training '{content.title}' assigned to {created_count} user(s)"
                + (f" ({skipped_count} already had active assignments)." if skipped_count else ".")
            )
            return redirect('awareness:dashboard')
    else:
        form = ProactiveAssignmentForm(initial=initial)

    return render(request, 'awareness/assign_awareness.html', {'form': form})


@security_staff_required
def create_awareness_module_view(request):
    """Allows Security Staff to author a new AwarenessContent module with custom Quiz questions."""
    if not AwarenessCategory.objects.exists():
        AwarenessRecommenderService.seed_initial_awareness_curriculum()

    if request.method == 'POST':
        form = AwarenessModuleCreateForm(request.POST)
        if form.is_valid():
            q_texts = request.POST.getlist('q_text')
            opt_as = request.POST.getlist('opt_a')
            opt_bs = request.POST.getlist('opt_b')
            opt_cs = request.POST.getlist('opt_c')
            opt_ds = request.POST.getlist('opt_d')
            corrects = request.POST.getlist('correct_opt')
            explanations = request.POST.getlist('q_explanation')

            valid_questions = []
            for idx, q_txt in enumerate(q_texts):
                q_txt = q_txt.strip()
                if not q_txt:
                    continue
                opts = [
                    ('A', opt_as[idx].strip() if idx < len(opt_as) else ''),
                    ('B', opt_bs[idx].strip() if idx < len(opt_bs) else ''),
                    ('C', opt_cs[idx].strip() if idx < len(opt_cs) else ''),
                    ('D', opt_ds[idx].strip() if idx < len(opt_ds) else ''),
                ]
                if any(not txt for _, txt in opts):
                    messages.error(request, f"Question {idx + 1} must have all 4 answer options filled in.")
                    return render(request, 'awareness/create_module.html', {'form': form})
                corr = corrects[idx] if idx < len(corrects) else 'A'
                expl = explanations[idx].strip() if idx < len(explanations) and explanations[idx].strip() else "Review the module content for details."
                valid_questions.append((q_txt, opts, corr, expl))

            if not valid_questions:
                messages.error(request, "Please add at least one custom quiz question.")
                return render(request, 'awareness/create_module.html', {'form': form})

            with transaction.atomic():
                content = form.save(commit=False)
                content.version = '1.0'
                content.save()

                quiz = Quiz.objects.create(
                    content=content,
                    title=f"{content.title} Assessment Quiz",
                    description=f"Custom assessment for {content.title}",
                    passing_score=form.cleaned_data['passing_score'],
                    max_attempts=5,
                    is_active=True,
                )

                for order_idx, (q_txt, opts, corr, expl) in enumerate(valid_questions, start=1):
                    question = Question.objects.create(
                        quiz=quiz,
                        question_text=q_txt,
                        explanation=expl,
                        order=order_idx,
                    )
                    for key, opt_txt in opts:
                        AnswerOption.objects.create(
                            question=question,
                            option_text=opt_txt,
                            is_correct=(key == corr),
                        )

                AuditLog.objects.create(
                    user=request.user,
                    action='AWARENESS_MODULE_CREATED',
                    target_entity=content.title,
                    ip_address=request.META.get('REMOTE_ADDR'),
                    details={'question_count': len(valid_questions), 'category': content.category.name}
                )

            messages.success(request, f"Awareness module '{content.title}' created with {len(valid_questions)} custom question(s)!")
            return redirect('awareness:content_detail', pk=content.pk)
    else:
        form = AwarenessModuleCreateForm()

    return render(request, 'awareness/create_module.html', {'form': form})


@security_staff_required
def add_custom_question_view(request, pk):
    """Adds an additional custom question to an existing awareness module's quiz."""
    content = get_object_or_404(AwarenessContent, pk=pk)
    quiz = content.quizzes.filter(is_active=True).first()
    if not quiz:
        quiz = Quiz.objects.create(
            content=content,
            title=f"{content.title} Assessment Quiz",
            passing_score=70.0,
            max_attempts=5,
            is_active=True,
        )

    if request.method == 'POST':
        form = CustomQuestionForm(request.POST)
        if form.is_valid():
            next_order = quiz.questions.count() + 1
            q = Question.objects.create(
                quiz=quiz,
                question_text=form.cleaned_data['question_text'],
                explanation=form.cleaned_data['explanation'],
                order=next_order,
            )
            corr = form.cleaned_data['correct_option']
            for key, field_name in [('A', 'option_a'), ('B', 'option_b'), ('C', 'option_c'), ('D', 'option_d')]:
                AnswerOption.objects.create(
                    question=q,
                    option_text=form.cleaned_data[field_name],
                    is_correct=(key == corr),
                )
            messages.success(request, f"Custom question added to '{content.title}'.")
            return redirect('awareness:content_detail', pk=content.pk)
    else:
        form = CustomQuestionForm()

    return render(request, 'awareness/add_question.html', {'form': form, 'content': content, 'quiz': quiz})


@security_staff_required
def edit_awareness_module_view(request, pk):
    """Updates an existing AwarenessContent module, its Quiz passing score, and its custom questions."""
    content = get_object_or_404(AwarenessContent, pk=pk)
    quiz = content.quizzes.filter(is_active=True).first()
    if not quiz:
        quiz = Quiz.objects.create(
            content=content,
            title=f"{content.title} Assessment Quiz",
            passing_score=70.0,
            max_attempts=5,
            is_active=True,
        )

    existing_questions = []
    for q in quiz.questions.prefetch_related('options').order_by('order'):
        opts = list(q.options.all())
        letters = ['A', 'B', 'C', 'D']
        opt_map = {}
        correct_letter = 'A'
        for idx, opt in enumerate(opts[:4]):
            opt_map[letters[idx]] = opt.option_text
            if opt.is_correct:
                correct_letter = letters[idx]
        existing_questions.append({
            'text': q.question_text,
            'opt_a': opt_map.get('A', ''),
            'opt_b': opt_map.get('B', ''),
            'opt_c': opt_map.get('C', ''),
            'opt_d': opt_map.get('D', ''),
            'correct': correct_letter,
            'explanation': q.explanation,
        })

    if request.method == 'POST':
        form = AwarenessModuleCreateForm(request.POST, instance=content)
        if form.is_valid():
            q_texts = request.POST.getlist('q_text')
            opt_as = request.POST.getlist('opt_a')
            opt_bs = request.POST.getlist('opt_b')
            opt_cs = request.POST.getlist('opt_c')
            opt_ds = request.POST.getlist('opt_d')
            corrects = request.POST.getlist('correct_opt')
            explanations = request.POST.getlist('q_explanation')

            valid_questions = []
            for idx, q_txt in enumerate(q_texts):
                q_txt = q_txt.strip()
                if not q_txt:
                    continue
                opts = [
                    ('A', opt_as[idx].strip() if idx < len(opt_as) else ''),
                    ('B', opt_bs[idx].strip() if idx < len(opt_bs) else ''),
                    ('C', opt_cs[idx].strip() if idx < len(opt_cs) else ''),
                    ('D', opt_ds[idx].strip() if idx < len(opt_ds) else ''),
                ]
                if any(not txt for _, txt in opts):
                    messages.error(request, f"Question {idx + 1} must have all 4 answer options filled in.")
                    return render(request, 'awareness/edit_module.html', {
                        'form': form, 'content': content, 'existing_questions': existing_questions
                    })
                corr = corrects[idx] if idx < len(corrects) else 'A'
                expl = explanations[idx].strip() if idx < len(explanations) and explanations[idx].strip() else "Review the module content for details."
                valid_questions.append((q_txt, opts, corr, expl))

            with transaction.atomic():
                updated_content = form.save()
                quiz.title = f"{updated_content.title} Assessment Quiz"
                quiz.passing_score = form.cleaned_data['passing_score']
                quiz.save(update_fields=['title', 'passing_score'])

                # Replace quiz questions with edited set
                quiz.questions.all().delete()
                for order_idx, (q_txt, opts, corr, expl) in enumerate(valid_questions, start=1):
                    question = Question.objects.create(
                        quiz=quiz,
                        question_text=q_txt,
                        explanation=expl,
                        order=order_idx,
                    )
                    for key, opt_txt in opts:
                        AnswerOption.objects.create(
                            question=question,
                            option_text=opt_txt,
                            is_correct=(key == corr),
                        )

                AuditLog.objects.create(
                    user=request.user,
                    action='AWARENESS_MODULE_UPDATED',
                    target_entity=updated_content.title,
                    ip_address=request.META.get('REMOTE_ADDR'),
                    details={'question_count': len(valid_questions)}
                )

            messages.success(request, f"Awareness module '{updated_content.title}' updated.")
            return redirect('awareness:content_detail', pk=updated_content.pk)
    else:
        form = AwarenessModuleCreateForm(instance=content, initial={'passing_score': quiz.passing_score})

    return render(request, 'awareness/edit_module.html', {
        'form': form,
        'content': content,
        'existing_questions': existing_questions,
    })


@security_staff_required
def delete_awareness_module_view(request, pk):
    """Deletes an AwarenessContent module and its associated quiz/assignments after confirmation."""
    content = get_object_or_404(AwarenessContent, pk=pk)
    if request.method == 'POST':
        title = content.title
        content.delete()
        AuditLog.objects.create(
            user=request.user,
            action='AWARENESS_MODULE_DELETED',
            target_entity=title,
            ip_address=request.META.get('REMOTE_ADDR'),
            details={'deleted_id': str(pk)}
        )
        messages.success(request, f"Awareness module '{title}' has been deleted.")
        return redirect('awareness:dashboard')

    return render(request, 'awareness/delete_module.html', {'content': content})


@security_staff_required
def category_list_view(request):
    """Lists all AwarenessCategories with module counts for management."""
    if not AwarenessCategory.objects.exists():
        AwarenessRecommenderService.seed_initial_awareness_curriculum()
    categories = AwarenessCategory.objects.prefetch_related('contents').all().order_by('name')
    return render(request, 'awareness/category_list.html', {'categories': categories})


@security_staff_required
def category_create_view(request):
    """Creates a new AwarenessCategory."""
    if request.method == 'POST':
        form = AwarenessCategoryForm(request.POST)
        if form.is_valid():
            cat = form.save()
            AuditLog.objects.create(
                user=request.user,
                action='AWARENESS_CATEGORY_CREATED',
                target_entity=cat.name,
                ip_address=request.META.get('REMOTE_ADDR'),
                details={'slug': cat.slug}
            )
            messages.success(request, f"Category '{cat.name}' created successfully.")
            return redirect('awareness:category_list')
    else:
        form = AwarenessCategoryForm()
    return render(request, 'awareness/category_form.html', {'form': form, 'title': 'Add Awareness Category'})


@security_staff_required
def category_edit_view(request, pk):
    """Edits an existing AwarenessCategory."""
    cat = get_object_or_404(AwarenessCategory, pk=pk)
    if request.method == 'POST':
        form = AwarenessCategoryForm(request.POST, instance=cat)
        if form.is_valid():
            cat = form.save()
            AuditLog.objects.create(
                user=request.user,
                action='AWARENESS_CATEGORY_UPDATED',
                target_entity=cat.name,
                ip_address=request.META.get('REMOTE_ADDR'),
                details={'slug': cat.slug, 'enabled': cat.enabled}
            )
            messages.success(request, f"Category '{cat.name}' updated.")
            return redirect('awareness:category_list')
    else:
        form = AwarenessCategoryForm(instance=cat)
    return render(request, 'awareness/category_form.html', {'form': form, 'title': f"Edit Category: {cat.name}", 'category': cat})


@security_staff_required
def category_delete_view(request, pk):
    """Deletes an AwarenessCategory after confirmation."""
    cat = get_object_or_404(AwarenessCategory, pk=pk)
    if request.method == 'POST':
        name = cat.name
        cat.delete()
        AuditLog.objects.create(
            user=request.user,
            action='AWARENESS_CATEGORY_DELETED',
            target_entity=name,
            ip_address=request.META.get('REMOTE_ADDR'),
            details={'deleted_id': str(pk)}
        )
        messages.success(request, f"Category '{name}' has been deleted.")
        return redirect('awareness:category_list')
    return render(request, 'awareness/category_delete.html', {'category': cat})





