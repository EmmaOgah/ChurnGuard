import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class Config:
    # ---------------------------------------------------------------
    # Flask core
    # ---------------------------------------------------------------
    SECRET_KEY = os.environ.get(
        "SECRET_KEY",
        "dev-only-change-this-3f8a9c2b7e1d4058ab6f9c2e7d1b4058a3c6e9f2b5d8a1c4e7f0b3d6a9c2e5",
    )

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = _env_int("SESSION_LIFETIME_SECONDS", 3600)

    # ---------------------------------------------------------------
    # MySQL / XAMPP
    # ---------------------------------------------------------------
    DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
    DB_USER = os.environ.get("DB_USER", "root")
    DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
    DB_NAME = os.environ.get("DB_NAME", "customer_churn_db")
    DB_PORT = _env_int("DB_PORT", 3306)

    DB_POOL_NAME = os.environ.get("DB_POOL_NAME", "churn_pool")
    DB_POOL_SIZE = _env_int("DB_POOL_SIZE", 5)

    # ---------------------------------------------------------------
    # Model / dataset paths
    # ---------------------------------------------------------------
    MODEL_PATH = os.path.join(BASE_DIR, "model", "churn_model.pkl")
    SCALER_PATH = os.path.join(BASE_DIR, "model", "scaler.pkl")
    DATASET_PATH = os.path.join(BASE_DIR, "dataset", "customer_churn.csv")

    # ---------------------------------------------------------------
    # CSRF / request limits
    # ---------------------------------------------------------------
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024

    # ---------------------------------------------------------------
    # Prediction thresholds
    # ---------------------------------------------------------------
    CHURN_DECISION_THRESHOLD = float(os.environ.get("CHURN_DECISION_THRESHOLD", "0.50"))
    RISK_HIGH_THRESHOLD = float(os.environ.get("RISK_HIGH_THRESHOLD", "0.70"))
    RISK_MEDIUM_THRESHOLD = float(os.environ.get("RISK_MEDIUM_THRESHOLD", "0.40"))

    # ---------------------------------------------------------------
    # Password reset + SMTP
    # ---------------------------------------------------------------
    RESET_TOKEN_TTL_MINUTES = _env_int("RESET_TOKEN_TTL_MINUTES", 30)
    RESET_MAX_REQUESTS_PER_HOUR = _env_int("RESET_MAX_REQUESTS_PER_HOUR", 5)
    RESET_IP_MAX_REQUESTS_PER_HOUR = _env_int("RESET_IP_MAX_REQUESTS_PER_HOUR", 20)

    SMTP_HOST = os.environ.get("SMTP_HOST", "")
    SMTP_PORT = _env_int("SMTP_PORT", 587)
    SMTP_USER = os.environ.get("SMTP_USER", "")
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", True)
    SMTP_FROM = os.environ.get("SMTP_FROM", "no-reply@churnguard.local")
    SMTP_FROM_NAME = os.environ.get("SMTP_FROM_NAME", "ChurnGuard")

    # ---------------------------------------------------------------
    # Logging
    # ---------------------------------------------------------------
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()


# -------------------------------------------------------------------
# Startup validation
# -------------------------------------------------------------------
def validate_config() -> None:
    errors = []

    if not Config.SECRET_KEY or len(Config.SECRET_KEY) < 32:
        errors.append("SECRET_KEY must be at least 32 characters long.")

    if Config.DB_PORT <= 0 or Config.DB_PORT > 65535:
        errors.append(f"DB_PORT out of range: {Config.DB_PORT}")

    if Config.DB_POOL_SIZE < 1:
        errors.append("DB_POOL_SIZE must be >= 1")

    if not (0.0 < Config.CHURN_DECISION_THRESHOLD < 1.0):
        errors.append("CHURN_DECISION_THRESHOLD must be between 0 and 1.")

    if not (0.0 < Config.RISK_MEDIUM_THRESHOLD < Config.RISK_HIGH_THRESHOLD < 1.0):
        errors.append(
            "Risk thresholds must satisfy 0 < RISK_MEDIUM_THRESHOLD < RISK_HIGH_THRESHOLD < 1."
        )

    if Config.RESET_TOKEN_TTL_MINUTES < 1:
        errors.append("RESET_TOKEN_TTL_MINUTES must be >= 1.")

    if Config.RESET_MAX_REQUESTS_PER_HOUR < 1:
        errors.append("RESET_MAX_REQUESTS_PER_HOUR must be >= 1.")

    if Config.RESET_IP_MAX_REQUESTS_PER_HOUR < 1:
        errors.append("RESET_IP_MAX_REQUESTS_PER_HOUR must be >= 1.")

    smtp_fields = [Config.SMTP_HOST, Config.SMTP_USER, Config.SMTP_PASSWORD]
    if any(smtp_fields) and not all(smtp_fields):
        errors.append(
            "SMTP is partially configured. Set SMTP_HOST, SMTP_USER, SMTP_PASSWORD together."
        )

    if Config.SMTP_PORT <= 0 or Config.SMTP_PORT > 65535:
        errors.append(f"SMTP_PORT out of range: {Config.SMTP_PORT}")

    if errors:
        raise RuntimeError("Invalid configuration:\n  - " + "\n  - ".join(errors))


if __name__ == "__main__":
    validate_config()
    print("Configuration OK")
    print(f"  DB: {Config.DB_USER}@{Config.DB_HOST}:{Config.DB_PORT}/{Config.DB_NAME}")
    print(f"  Dataset: {Config.DATASET_PATH}")
    print(f"  Model:   {Config.MODEL_PATH}")
    print(f"  Decision threshold: {Config.CHURN_DECISION_THRESHOLD}")
    print(f"  Risk: Medium >= {Config.RISK_MEDIUM_THRESHOLD}, High >= {Config.RISK_HIGH_THRESHOLD}")
    print(f"  Reset token TTL (min): {Config.RESET_TOKEN_TTL_MINUTES}")
    print(f"  Reset rate limit (per email/hour): {Config.RESET_MAX_REQUESTS_PER_HOUR}")
    print(f"  Reset rate limit (per IP/hour): {Config.RESET_IP_MAX_REQUESTS_PER_HOUR}")
    smtp_state = "configured" if (Config.SMTP_HOST and Config.SMTP_USER and Config.SMTP_PASSWORD) else "not configured"
    print(f"  SMTP: {smtp_state} (host={Config.SMTP_HOST or '-'}, port={Config.SMTP_PORT})")