def user_role_context(request):
    """Context processor providing user role and clearance flags to all templates."""
    if not request.user.is_authenticated:
        return {
            'current_user_role': None,
            'is_super_admin': False,
            'is_security_admin': False,
            'is_security_analyst': False,
            'is_security_staff': False,
            'is_normal_user': False,
        }
    user = request.user
    return {
        'current_user_role': getattr(user, 'role', 'NORMAL_USER'),
        'is_super_admin': getattr(user, 'is_super_admin', False),
        'is_security_admin': getattr(user, 'is_security_admin', False),
        'is_security_analyst': getattr(user, 'is_security_analyst', False),
        'is_security_staff': getattr(user, 'is_security_staff', False),
        'is_normal_user': getattr(user, 'is_normal_user', True),
    }

