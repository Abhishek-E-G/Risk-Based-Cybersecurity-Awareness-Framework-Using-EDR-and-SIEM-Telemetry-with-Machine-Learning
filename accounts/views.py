from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.urls import reverse
from .models import User, Department
from .forms import LoginForm, CustomUserCreationForm, CustomUserChangeForm, DepartmentForm
from .permissions import security_admin_required, security_staff_required

def user_login(request):
    if request.user.is_authenticated:
        return redirect('analytics:dashboard')
    if request.method == 'POST':
        form = LoginForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            messages.success(request, f"Welcome back, {user.username} ({user.get_role_display()}).")
            next_url = request.GET.get('next')
            if next_url:
                return redirect(next_url)
            return redirect('analytics:dashboard')
        else:
            messages.error(request, "Invalid username or password.")
    else:
        form = LoginForm()
    return render(request, 'accounts/login.html', {'form': form})


@login_required
def user_logout(request):
    logout(request)
    messages.info(request, "You have been logged out.")
    return redirect('accounts:login')


@login_required
def profile_view(request):
    user = request.user
    if request.method == 'POST':
        form = CustomUserChangeForm(request.POST, instance=user)
        # Prevent non-admins from changing their own role or active status
        if not user.is_security_admin:
            form.fields.pop('role', None)
            form.fields.pop('is_active', None)
            form.fields.pop('department', None)
        if form.is_valid():
            form.save()
            messages.success(request, "Your profile has been updated.")
            return redirect('accounts:profile')
    else:
        form = CustomUserChangeForm(instance=user)
        if not user.is_security_admin:
            form.fields.pop('role', None)
            form.fields.pop('is_active', None)
            form.fields.pop('department', None)
    return render(request, 'accounts/profile.html', {'form': form, 'user_obj': user})


@security_admin_required
def user_list_view(request):
    users = User.objects.select_related('department').all().order_by('-date_joined')
    return render(request, 'accounts/user_list.html', {'users': users})


@security_admin_required
def user_create_view(request):
    if request.method == 'POST':
        form = CustomUserCreationForm(request.POST)
        if form.is_valid():
            new_user = form.save()
            messages.success(request, f"User '{new_user.username}' created successfully.")
            return redirect('accounts:user_list')
    else:
        form = CustomUserCreationForm()
    return render(request, 'accounts/user_form.html', {'form': form, 'title': 'Create New User'})


@security_admin_required
def user_edit_view(request, pk):
    target_user = get_object_or_404(User, pk=pk)
    if request.method == 'POST':
        form = CustomUserChangeForm(request.POST, instance=target_user)
        if form.is_valid():
            form.save()
            messages.success(request, f"User '{target_user.username}' updated.")
            return redirect('accounts:user_list')
    else:
        form = CustomUserChangeForm(instance=target_user)
    return render(request, 'accounts/user_form.html', {'form': form, 'title': f"Edit User: {target_user.username}", 'target_user': target_user})

