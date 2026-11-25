from functools import wraps
from flask import abort, redirect, url_for, flash
from flask_login import current_user


ROLE_PERMISSIONS = {
    "super_admin": {
        "dashboard", "users", "customers_full", "predict", "history_full",
        "reports_full", "model_eval", "settings_full", "audit_full",
        "followup_full",
    },
    "admin": {
        "dashboard", "customers_full", "predict", "history_full",
        "reports_full", "settings_limited", "audit_limited", "followup_full",
    },
    "data_analyst": {
        "dashboard_view", "customers_view", "predict", "history_view",
        "reports_full", "model_eval",
    },
    "support_officer": {
        "dashboard_limited", "customers_assigned", "history_assigned",
        "reports_limited", "followup_full",
    },
    "viewer": {
        "dashboard_view", "history_view", "reports_view",
    },
}


def has_permission(permission: str) -> bool:
    if not current_user.is_authenticated:
        return False
    perms = ROLE_PERMISSIONS.get(current_user.role_name, set())
    return permission in perms


def permission_required(*permissions, any_of=False):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for("login"))
            user_perms = ROLE_PERMISSIONS.get(current_user.role_name, set())
            if any_of:
                ok = any(p in user_perms for p in permissions)
            else:
                ok = all(p in user_perms for p in permissions)
            if not ok:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def role_required(*role_names):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for("login"))
            if current_user.role_name not in role_names:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator