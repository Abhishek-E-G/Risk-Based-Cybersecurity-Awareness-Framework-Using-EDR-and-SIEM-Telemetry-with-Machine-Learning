from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.utils import timezone
from .models import Quiz, Question, AnswerOption, QuizAttempt
from awareness.models import AwarenessAssignment, AssignmentStatus, AwarenessContent

@login_required
def quiz_take_view(request, pk):
    quiz = get_object_or_404(Quiz.objects.prefetch_related('questions__options'), pk=pk)

    # Check attempt count limit
    attempts_count = QuizAttempt.objects.filter(user=request.user, quiz=quiz).count()
    if attempts_count >= quiz.max_attempts:
        messages.error(request, f"You have reached the maximum number of attempts ({quiz.max_attempts}) for this quiz.")
        return redirect('awareness:content_detail', pk=quiz.content.pk)

    # Find associated assignment
    assignment = AwarenessAssignment.objects.filter(
        user=request.user,
        content=quiz.content,
        status__in=[AssignmentStatus.ASSIGNED, AssignmentStatus.IN_PROGRESS]
    ).first()

    questions = list(quiz.questions.all().order_by('order'))
    if not questions:
        # Seed questions if none exist
        seed_sample_questions_for_quiz(quiz)
        questions = list(quiz.questions.all().order_by('order'))

    if request.method == 'POST':
        total_questions = len(questions)
        correct_count = 0
        user_submissions = {}

        for q in questions:
            selected_option_id = request.POST.get(f"question_{q.id}")
            user_submissions[str(q.id)] = selected_option_id
            if selected_option_id:
                opt = AnswerOption.objects.filter(id=selected_option_id, question=q).first()
                if opt and opt.is_correct:
                    correct_count += 1

        score_percent = round((correct_count / total_questions) * 100.0, 1) if total_questions > 0 else 0.0
        passed = score_percent >= quiz.passing_score

        attempt = QuizAttempt.objects.create(
            user=request.user,
            quiz=quiz,
            assignment=assignment,
            score=score_percent,
            passed=passed,
            total_questions=total_questions,
            correct_answers_count=correct_count,
            answers_submitted=user_submissions
        )

        if passed and assignment:
            assignment.status = AssignmentStatus.COMPLETED
            assignment.completed_at = timezone.now()
            assignment.save(update_fields=['status', 'completed_at'])
            messages.success(request, f"Congratulations! You passed the quiz with {score_percent:.1f}% score. Module marked as completed.")
        elif passed:
            messages.success(request, f"Congratulations! You passed with {score_percent:.1f}%.")
        else:
            messages.warning(request, f"You scored {score_percent:.1f}%. Passing score is {quiz.passing_score}%. Review the explanations below and try again.")

        return redirect('training:quiz_result', pk=attempt.pk)

    return render(request, 'training/quiz_take.html', {
        'quiz': quiz,
        'questions': questions,
        'assignment': assignment,
        'attempts_count': attempts_count,
    })


@login_required
def quiz_result_view(request, pk):
    attempt = get_object_or_404(
        QuizAttempt.objects.select_related('quiz', 'quiz__content', 'user'),
        pk=pk
    )
    # Ensure users only view their own attempts unless security staff
    if attempt.user != request.user and not request.user.is_security_staff:
        messages.error(request, "Permission denied.")
        return redirect('awareness:dashboard')

    # Construct question-by-question breakdown
    questions_breakdown = []
    for q in attempt.quiz.questions.all().order_by('order'):
        selected_id = attempt.answers_submitted.get(str(q.id))
        selected_option = AnswerOption.objects.filter(id=selected_id).first() if selected_id else None
        correct_option = q.options.filter(is_correct=True).first()
        is_user_correct = bool(selected_option and selected_option.is_correct)

        questions_breakdown.append({
            'question': q,
            'selected_option': selected_option,
            'correct_option': correct_option,
            'is_user_correct': is_user_correct,
            'explanation': q.explanation
        })

    return render(request, 'training/quiz_result.html', {
        'attempt': attempt,
        'questions_breakdown': questions_breakdown,
    })


def seed_sample_questions_for_quiz(quiz: Quiz):
    """Generates educational multi-choice questions for the quiz."""
    content_title = quiz.content.title.lower()

    if 'phishing' in content_title or 'url' in content_title:
        q1 = Question.objects.create(
            quiz=quiz,
            question_text="You receive an email claiming your corporate account will be disabled unless you verify your password at 'https://sso.mycompany.portal-auth.test/login'. What is the true root domain?",
            explanation="The actual domain is determined by the last two segments before the first forward slash. In this URL, 'portal-auth.test' is the root domain, not 'mycompany'.",
            order=1
        )
        AnswerOption.objects.create(question=q1, option_text="mycompany.portal-auth.test", is_correct=False)
        AnswerOption.objects.create(question=q1, option_text="portal-auth.test", is_correct=True)
        AnswerOption.objects.create(question=q1, option_text="sso.mycompany", is_correct=False)
        AnswerOption.objects.create(question=q1, option_text="mycompany.com", is_correct=False)

        q2 = Question.objects.create(
            quiz=quiz,
            question_text="What is the most effective immediate action when you identify a spear-phishing attempt in your corporate inbox?",
            explanation="Reporting the email via the official SOC/IT security reporting plugin allows security analysts to block the malicious sender and domain enterprise-wide.",
            order=2
        )
        AnswerOption.objects.create(question=q2, option_text="Forward the message to your team members as an attachment.", is_correct=False)
        AnswerOption.objects.create(question=q2, option_text="Reply to the sender to verify if they are legitimate.", is_correct=False)
        AnswerOption.objects.create(question=q2, option_text="Report the email using the SOC Phish Alert mechanism and do not click links.", is_correct=True)
        AnswerOption.objects.create(question=q2, option_text="Click the link to verify if it is really malicious.", is_correct=False)

    elif 'credential' in content_title or 'mfa' in content_title or 'auth' in content_title:
        q1 = Question.objects.create(
            quiz=quiz,
            question_text="You receive repeated unexpected MFA push notifications on your phone at 2:00 AM. What does this most likely signify?",
            explanation="This is an MFA fatigue / prompt-bombing attack. The threat actor likely knows your valid password and is attempting to badger you into approving the push.",
            order=1
        )
        AnswerOption.objects.create(question=q1, option_text="A routine IT system synchronization glitch.", is_correct=False)
        AnswerOption.objects.create(question=q1, option_text="Your password has been compromised and an attacker is conducting an MFA fatigue attack.", is_correct=True)
        AnswerOption.objects.create(question=q1, option_text="Your phone needs a software update.", is_correct=False)
        AnswerOption.objects.create(question=q1, option_text="An administrator is testing your account credentials.", is_correct=False)

        q2 = Question.objects.create(
            quiz=quiz,
            question_text="How should you respond to unexpected MFA push prompts?",
            explanation="Deny the prompt immediately, alert the Security Operations Center, and change your password from an isolated trusted device.",
            order=2
        )
        AnswerOption.objects.create(question=q2, option_text="Click Approve to stop the phone from vibrating.", is_correct=False)
        AnswerOption.objects.create(question=q2, option_text="Reject the prompt, notify security analysts immediately, and change your password.", is_correct=True)
        AnswerOption.objects.create(question=q2, option_text="Turn off your phone and ignore it until morning.", is_correct=False)
        AnswerOption.objects.create(question=q2, option_text="Share the push notification screenshot on social media.", is_correct=False)

    else:
        q1 = Question.objects.create(
            quiz=quiz,
            question_text="Why do attackers disguise executable malware with double extensions like 'Invoice_May2026.pdf.exe'?",
            explanation="Windows file explorer hides known extensions by default, making the executable appear as a harmless PDF icon.",
            order=1
        )
        AnswerOption.objects.create(question=q1, option_text="To make the file download faster.", is_correct=False)
        AnswerOption.objects.create(question=q1, option_text="To deceive users who rely on the visible file icon rather than true extension.", is_correct=True)
        AnswerOption.objects.create(question=q1, option_text="To encrypt the file contents with PDF security.", is_correct=False)
        AnswerOption.objects.create(question=q1, option_text="Because PDF files require an EXE companion to open.", is_correct=False)

        q2 = Question.objects.create(
            quiz=quiz,
            question_text="If an office document prompts you to 'Enable Macros / Enable Content' to view an invoice, what should you do?",
            explanation="Malicious macros are a primary vector for dropping ransomware and trojans. Do not enable macros on unverified external files.",
            order=2
        )
        AnswerOption.objects.create(question=q2, option_text="Enable the macro to view the text.", is_correct=False)
        AnswerOption.objects.create(question=q2, option_text="Do not enable macros, close the document, and consult the security team.", is_correct=True)
        AnswerOption.objects.create(question=q2, option_text="Save the file as a plain text file.", is_correct=False)
        AnswerOption.objects.create(question=q2, option_text="Disable antivirus to see if it opens.", is_correct=False)

