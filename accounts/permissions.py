from functools import wraps
from django.core.exceptions import PermissionDenied
from django.contrib.auth.decorators import login_required
from rest_framework import permissions

def role_required(*allowed_roles):
    """View decorator checking if the authenticated user has one of allowed roles."""
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def _wrapped_view(request, *args, **kwargs):
            if request.user.is_superuser:
                return view_func(request, *args, **kwargs)
            if request.user.role in allowed_roles:
                return view_func(request, *args, **kwargs)
            raise PermissionDenied("You do not have the required security role to access this resource.")
        return _wrapped_view
    return decorator


def security_staff_required(view_func):
    """Allows SECURITY_ANALYST, SECURITY_ADMIN, and SUPER_ADMIN."""
    @wraps(view_func)
    @login_required
    def _wrapped_view(request, *args, **kwargs):
        if request.user.is_security_staff:
            return view_func(request, *args, **kwargs)
        raise PermissionDenied("Security clearance required (Analyst/Admin).")
    return _wrapped_view


def security_admin_required(view_func):
    """Allows SECURITY_ADMIN and SUPER_ADMIN."""
    @wraps(view_func)
    @login_required
    def _wrapped_view(request, *args, **kwargs):
        if request.user.is_security_admin:
            return view_func(request, *args, **kwargs)
        raise PermissionDenied("Security administrative clearance required.")
    return _wrapped_view


class IsSecurityStaff(permissions.BasePermission):
    """DRF permission: Allow only security staff (analysts/admins)."""
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.is_security_staff)


class IsSecurityAdmin(permissions.BasePermission):
    """DRF permission: Allow only security admins and superusers."""
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.is_security_admin)

