import re
from datetime import datetime

from config import Config
import hashlib
import secrets



USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{4,50}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PASSWORD_RE = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]).{8,64}$"
)
FULL_NAME_RE = re.compile(r"^[A-Za-z .'-]+$")


def validate_username(username: str) -> str:
    if not username or not USERNAME_RE.match(username):
        raise ValueError("Username must be 4-50 characters: letters, numbers, underscores only.")
    return username


def validate_email(email: str) -> str:
    if not email or not EMAIL_RE.match(email):
        raise ValueError("Please enter a valid email address.")
    return email.lower()


def validate_password(password: str) -> str:
    if not password or not PASSWORD_RE.match(password):
        raise ValueError(
            "Password must be 8-64 characters and contain at least one uppercase letter, "
            "one lowercase letter, one number, and one special character."
        )
    return password


def validate_full_name(name: str) -> str:
    name = (name or "").strip()
    if len(name) < 2 or len(name) > 100:
        raise ValueError("Full name must be between 2 and 100 characters.")
    if not FULL_NAME_RE.match(name):
        raise ValueError("Full name contains invalid characters.")
    return name


def validate_role(role_name: str, allowed: list) -> str:
    if role_name not in allowed:
        raise ValueError("Invalid role selected.")
    return role_name


def sanitize_string(value: str, max_len: int = 255) -> str:
    value = (value or "").strip()
    if len(value) > max_len:
        raise ValueError(f"Value exceeds maximum length of {max_len}.")
    return value


def parse_float(value, field_name: str) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field_name} must be a valid number.")


def parse_int(value, field_name: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field_name} must be a valid integer.")


def classify_risk(probability: float) -> str:
    if probability >= Config.RISK_HIGH_THRESHOLD:
        return "High Risk"
    if probability >= Config.RISK_MEDIUM_THRESHOLD:
        return "Medium Risk"
    return "Low Risk"


def retention_action(risk_level: str) -> str:
    mapping = {
        "High Risk": "Contact customer immediately with a personalized retention offer and escalate to the retention team.",
        "Medium Risk": "Schedule a follow-up call and offer a loyalty discount or service upgrade.",
        "Low Risk": "Maintain regular engagement and monitor usage patterns monthly.",
    }
    return mapping.get(risk_level, "Monitor customer activity.")


def now_str() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
def generate_reset_token() -> tuple[str, str]:
    """Return (plain_token, token_hash). The plain token goes to the user; only the hash is stored."""
    plain = secrets.token_urlsafe(32)
    digest = hashlib.sha256(plain.encode("utf-8")).hexdigest()
    return plain, digest


def hash_reset_token(plain: str) -> str:
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


def mask_email(email: str) -> str:
    """Return a partially masked email for display after the reset request."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*" * (len(local) - 1) if local else "*"
    else:
        masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked_local}@{domain}"
