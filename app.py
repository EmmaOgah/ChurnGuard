import os
import io
import csv
import uuid
import joblib
import pandas as pd
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    session, abort, send_file, jsonify,
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash

from config import Config, validate_config
from database.db_connection import execute_query
from utils.helpers import (
    validate_username, validate_email, validate_password, validate_full_name,
    validate_role, sanitize_string, parse_float, parse_int,
    classify_risk, retention_action,
)
from utils.decorators import permission_required, role_required, has_permission
from model.preprocess import dataframe_from_form
from datetime import datetime, timedelta
from utils.mailer import send_email, MailerError
from utils.helpers import generate_reset_token, hash_reset_token, mask_email


app = Flask(__name__)
app.config.from_object(Config)
validate_config()
app = Flask(__name__)
app.config.from_object(Config)
validate_config()

# Fresh per-process identifier used to force session reset on server restart.
_SERVER_BOOT_ID = str(uuid.uuid4())


@app.before_request
def enforce_fresh_session_after_boot():
    """
    Guarantee that on every server start, the first request from any browser
    with a stale session cookie is treated as a new, unauthenticated session.
    The user is sent to the landing page.
    """
    stored_boot = session.get("_boot_id")
    if stored_boot != _SERVER_BOOT_ID:
        # Stale session (cookie predates the current server process).
        had_session = bool(session)
        session.clear()
        session["_boot_id"] = _SERVER_BOOT_ID
        if had_session and current_user.is_authenticated:
            # Force the login manager to forget the previous identity.
            logout_user()
        if request.endpoint not in ("landing", "static", "login", "register"):
            # Redirect any deep link that depended on the stale session.
            return redirect(url_for("landing"))

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message_category = "warning"
# ---------- Jinja globals ----------
@app.context_processor
def inject_permissions():
    """Expose has_permission() and current_user to all templates."""
    return {
        "has_permission": has_permission,
        "current_user": current_user,
    }


# ---------- User model ----------
class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.full_name = row["full_name"]
        self.username = row["username"]
        self.email = row["email"]
        self.password_hash = row["password_hash"]
        self.role_name = row["role_name"]
        self.is_active_flag = bool(row["is_active"])

    @property
    def is_active(self):
        return self.is_active_flag


@login_manager.user_loader
def load_user(user_id):
    row = execute_query(
        """SELECT a.id, a.full_name, a.username, a.email, a.password_hash,
                  a.is_active, r.name AS role_name
           FROM admins a JOIN roles r ON a.role_id = r.id
           WHERE a.id = %s""",
        (user_id,), fetchone=True,
    )
    return User(row) if row else None


# ---------- Model loading ----------
_model_bundle = None


def get_model():
    global _model_bundle
    if _model_bundle is None:
        if not os.path.exists(Config.MODEL_PATH):
            raise RuntimeError("Trained model not found. Run model/train_model.py first.")
        _model_bundle = joblib.load(Config.MODEL_PATH)
    return _model_bundle


# ---------- Audit ----------
def audit(action: str, details: str):
    try:
        ip = request.remote_addr if request else None
        execute_query(
            "INSERT INTO audit_logs (admin_id, action, details, ip_address) VALUES (%s,%s,%s,%s)",
            (current_user.id if current_user.is_authenticated else None, action, details[:500], ip),
            commit=True,
        )
    except Exception:
        pass


# ---------- Routes ----------
# ---------- Startup session reset marker ----------
# Generated fresh every time the process starts.
_SERVER_BOOT_ID = str(uuid.uuid4())


@app.route("/")
def landing():
    """Public landing page. Never auto-redirects logged-in users."""
    return render_template("landing.html", current_year=datetime.utcnow().year)

@app.route("/register", methods=["GET", "POST"])
def register():
    # Registration always shows the form; logged-in users can still open it,
    # though the created account will be independent of their current session.
    if request.method == "POST":
        try:
            full_name = validate_full_name(request.form.get("full_name", ""))
            username = validate_username(request.form.get("username", ""))
            email = validate_email(request.form.get("email", ""))
            password = validate_password(request.form.get("password", ""))
            confirm = request.form.get("confirm_password", "")
            if password != confirm:
                raise ValueError("Passwords do not match.")

            existing = execute_query(
                "SELECT id FROM admins WHERE username=%s OR email=%s",
                (username, email), fetchone=True,
            )
            if existing:
                raise ValueError("Username or email already registered.")

            role_row = execute_query(
                "SELECT id FROM roles WHERE name=%s", ("admin",), fetchone=True
            )
            if not role_row:
                raise RuntimeError("Default role 'admin' missing. Run database/customer_churn.sql.")

            execute_query(
                """INSERT INTO admins (full_name, username, email, password_hash, role_id)
                   VALUES (%s,%s,%s,%s,%s)""",
                (full_name, username, email, generate_password_hash(password), role_row["id"]),
                commit=True,
            )
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))
        except ValueError as ve:
            flash(str(ve), "danger")
        except Exception:
            flash("Registration failed due to a server error.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    # Allow authenticated users to view the login form again (useful after
    # returning to the landing page). A successful login refreshes the session.
    if request.method == "POST":
        try:
            username = validate_username(request.form.get("username", ""))
            password = request.form.get("password", "")
            if not password:
                raise ValueError("Password is required.")

            row = execute_query(
                """SELECT a.id, a.full_name, a.username, a.email, a.password_hash,
                          a.is_active, r.name AS role_name
                   FROM admins a JOIN roles r ON a.role_id = r.id
                   WHERE a.username=%s""",
                (username,), fetchone=True,
            )
            if not row or not check_password_hash(row["password_hash"], password):
                raise ValueError("Invalid username or password.")
            if not row["is_active"]:
                raise ValueError("Account is deactivated. Contact the Super Administrator.")

            user = User(row)
            login_user(user, remember=False)
            session.permanent = True
            execute_query(
                "UPDATE admins SET last_login=NOW() WHERE id=%s",
                (user.id,), commit=True,
            )
            audit("LOGIN", f"User {username} logged in.")
            return redirect(url_for("dashboard"))
        except ValueError as ve:
            flash(str(ve), "danger")
        except Exception:
            flash("Login failed due to a server error.", "danger")

    return render_template("login.html")
# ---------- Forgot / Reset Password ----------

RESET_MAX_PER_HOUR = None  # computed from Config


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        try:
            email = validate_email(request.form.get("email", ""))
            ip = request.remote_addr

            # Enforce per-email rate limit (excludes used/expired tokens).
            window_start = datetime.utcnow() - timedelta(hours=1)
            recent_for_email = execute_query(
                """SELECT COUNT(*) AS c FROM password_reset_tokens t
                   JOIN admins a ON a.id = t.admin_id
                   WHERE a.email = %s AND t.created_at >= %s""",
                (email, window_start), fetchone=True,
            )["c"]
            recent_for_ip = execute_query(
                """SELECT COUNT(*) AS c FROM password_reset_tokens
                   WHERE requested_ip = %s AND created_at >= %s""",
                (ip, window_start), fetchone=True,
            )["c"]

            if recent_for_email >= Config.RESET_MAX_REQUESTS_PER_HOUR:
                raise ValueError(
                    "Too many reset requests for this email. Try again later."
                )
            if recent_for_ip >= Config.RESET_IP_MAX_REQUESTS_PER_HOUR:
                raise ValueError(
                    "Too many reset requests from this network. Try again later."
                )

            admin_row = execute_query(
                "SELECT id, email, is_active FROM admins WHERE email=%s",
                (email,), fetchone=True,
            )

            # Even if the account does not exist, respond identically so we do not leak
            # whether an email is registered.
            if admin_row and admin_row["is_active"]:
                plain_token, token_hash = generate_reset_token()
                expires_at = datetime.utcnow() + timedelta(
                    minutes=Config.RESET_TOKEN_TTL_MINUTES
                )
                execute_query(
                    """INSERT INTO password_reset_tokens
                       (admin_id, token_hash, requested_ip, expires_at)
                       VALUES (%s, %s, %s, %s)""",
                    (admin_row["id"], token_hash, ip, expires_at),
                    commit=True,
                )

                subject = "ChurnGuard - Password Reset Token"
                text_body = (
                    f"Someone (hopefully you) requested a password reset for "
                    f"the ChurnGuard account associated with {email}.\n\n"
                    f"Your reset token is:\n\n{plain_token}\n\n"
                    f"Enter this token on the Reset Password page. It expires in "
                    f"{Config.RESET_TOKEN_TTL_MINUTES} minutes and can be used only once.\n\n"
                    f"If you did not request this, ignore this email; your password "
                    f"will remain unchanged.\n"
                )
                html_body = (
                    f"<p>Someone (hopefully you) requested a password reset for the "
                    f"ChurnGuard account associated with <strong>{email}</strong>.</p>"
                    f"<p>Your reset token is:</p>"
                    f"<p style='font-family:monospace;font-size:16px;background:#f3f4f6;"
                    f"padding:12px;border-radius:8px;'>{plain_token}</p>"
                    f"<p>Enter this token on the Reset Password page. It expires in "
                    f"{Config.RESET_TOKEN_TTL_MINUTES} minutes and can be used only once.</p>"
                    f"<p>If you did not request this, ignore this email; your password "
                    f"will remain unchanged.</p>"
                )

                try:
                    send_email(email, subject, text_body, html_body)
                except MailerError as me:
                    # Token is already stored; surface a real error so the operator
                    # can fix SMTP configuration. Do not expose internal details
                    # to the end-user beyond a generic message.
                    audit("RESET_EMAIL_FAIL", f"email={email} reason={me}")
                    raise ValueError(
                        "The reset email could not be delivered. "
                        "Please try again later or contact the administrator."
                    )

            audit("RESET_REQUEST", f"email={mask_email(email)} ip={ip}")
            flash(
                f"If an account exists for {mask_email(email)}, a reset token has been sent.",
                "info",
            )
            return redirect(url_for("reset_password"))

        except ValueError as ve:
            flash(str(ve), "danger")
        except Exception:
            flash("Password reset request failed due to a server error.", "danger")

    return render_template("forgot_password.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    if request.method == "POST":
        try:
            token = sanitize_string(request.form.get("token", ""), 128)
            if not token or len(token) < 16:
                raise ValueError("Please paste the full reset token from the email.")

            new_password = validate_password(request.form.get("password", ""))
            confirm = request.form.get("confirm_password", "")
            if new_password != confirm:
                raise ValueError("Passwords do not match.")

            token_hash = hash_reset_token(token)
            row = execute_query(
                """SELECT t.id, t.admin_id, t.expires_at, t.used_at
                   FROM password_reset_tokens t
                   WHERE t.token_hash = %s""",
                (token_hash,), fetchone=True,
            )
            if not row:
                raise ValueError("Invalid reset token.")
            if row["used_at"] is not None:
                raise ValueError("This token has already been used.")
            if row["expires_at"] < datetime.utcnow():
                raise ValueError("This token has expired. Please request a new one.")

            execute_query(
                "UPDATE admins SET password_hash=%s WHERE id=%s",
                (generate_password_hash(new_password), row["admin_id"]),
                commit=True,
            )
            execute_query(
                "UPDATE password_reset_tokens SET used_at=%s WHERE id=%s",
                (datetime.utcnow(), row["id"]), commit=True,
            )
            # Invalidate any other outstanding tokens for this account.
            execute_query(
                """UPDATE password_reset_tokens SET used_at=%s
                   WHERE admin_id=%s AND used_at IS NULL""",
                (datetime.utcnow(), row["admin_id"]), commit=True,
            )
            audit("RESET_SUCCESS", f"admin_id={row['admin_id']}")
            flash("Password reset successfully. Please log in.", "success")
            return redirect(url_for("login"))

        except ValueError as ve:
            flash(str(ve), "danger")
        except Exception as e:
            app.logger.exception("add_customer failed")
            flash(f"Could not add customer: {e}", "danger")

    return render_template("reset_password.html")


@app.route("/logout")
@login_required
def logout():
    audit("LOGOUT", f"User {current_user.username} logged out.")
    logout_user()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("landing"))

@app.route("/dashboard")
@login_required
def dashboard():
    if not (
        has_permission("dashboard")
        or has_permission("dashboard_view")
        or has_permission("dashboard_limited")
    ):
        abort(403)
    total_customers = execute_query("SELECT COUNT(*) AS c FROM customers", fetchone=True)["c"]
    total_predictions = execute_query("SELECT COUNT(*) AS c FROM predictions", fetchone=True)["c"]
    high_risk = execute_query(
        "SELECT COUNT(*) AS c FROM predictions WHERE risk_level='High Risk'", fetchone=True
    )["c"]
    medium_risk = execute_query(
        "SELECT COUNT(*) AS c FROM predictions WHERE risk_level='Medium Risk'", fetchone=True
    )["c"]
    low_risk = execute_query(
        "SELECT COUNT(*) AS c FROM predictions WHERE risk_level='Low Risk'", fetchone=True
    )["c"]
    churn_rate = (
        round((high_risk + medium_risk) / total_predictions * 100, 2)
        if total_predictions else 0.0
    )

    recent = execute_query(
        """SELECT p.id, c.customer_id, p.churn_probability, p.prediction_label,
                  p.risk_level, p.created_at
           FROM predictions p JOIN customers c ON p.customer_id=c.id
           ORDER BY p.created_at DESC LIMIT 10""",
        fetch=True,
    ) or []

    return render_template(
        "dashboard.html",
        total_customers=total_customers,
        total_predictions=total_predictions,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        churn_rate=churn_rate,
        recent=recent,
    )


# ---------- Users management (Super Admin) ----------
@app.route("/users")
@login_required
@permission_required("users")
def users():
    rows = execute_query(
        """SELECT a.id, a.full_name, a.username, a.email, a.is_active,
                  a.last_login, a.created_at, r.name AS role_name
           FROM admins a JOIN roles r ON a.role_id=r.id
           ORDER BY a.created_at DESC""",
        fetch=True,
    ) or []
    roles = execute_query("SELECT id, name FROM roles ORDER BY id", fetch=True) or []
    return render_template("users.html", users=rows, roles=roles)


@app.route("/users/create", methods=["POST"])
@login_required
@permission_required("users")
def create_user():
    try:
        full_name = validate_full_name(request.form.get("full_name", ""))
        username = validate_username(request.form.get("username", ""))
        email = validate_email(request.form.get("email", ""))
        password = validate_password(request.form.get("password", ""))
        role_name = validate_role(
            request.form.get("role", ""),
            ["super_admin", "admin", "data_analyst", "support_officer", "viewer"],
        )
        existing = execute_query(
            "SELECT id FROM admins WHERE username=%s OR email=%s",
            (username, email), fetchone=True,
        )
        if existing:
            raise ValueError("Username or email already exists.")
        role_row = execute_query("SELECT id FROM roles WHERE name=%s", (role_name,), fetchone=True)
        if not role_row:
            raise ValueError("Invalid role.")
        execute_query(
            """INSERT INTO admins (full_name, username, email, password_hash, role_id)
               VALUES (%s,%s,%s,%s,%s)""",
            (full_name, username, email, generate_password_hash(password), role_row["id"]),
            commit=True,
        )
        audit("USER_CREATE", f"Created user {username} with role {role_name}.")
        flash("User created successfully.", "success")
    except ValueError as ve:
        flash(str(ve), "danger")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/toggle", methods=["POST"])
@login_required
@permission_required("users")
def toggle_user(user_id):
    row = execute_query(
        "SELECT id, username, is_active FROM admins WHERE id=%s", (user_id,), fetchone=True
    )
    if not row:
        abort(404)
    if row["id"] == current_user.id:
        flash("You cannot deactivate your own account.", "danger")
        return redirect(url_for("users"))
    new_status = 0 if row["is_active"] else 1
    execute_query("UPDATE admins SET is_active=%s WHERE id=%s", (new_status, user_id), commit=True)
    audit("USER_TOGGLE", f"Set user {row['username']} active={new_status}.")
    flash("User status updated.", "success")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/role", methods=["POST"])
@login_required
@permission_required("users")
def change_role(user_id):
    try:
        role_name = validate_role(
            request.form.get("role", ""),
            ["super_admin", "admin", "data_analyst", "support_officer", "viewer"],
        )
        role_row = execute_query("SELECT id FROM roles WHERE name=%s", (role_name,), fetchone=True)
        if not role_row:
            raise ValueError("Invalid role.")
        execute_query(
            "UPDATE admins SET role_id=%s WHERE id=%s", (role_row["id"], user_id), commit=True
        )
        audit("USER_ROLE", f"Changed role of user {user_id} to {role_name}.")
        flash("Role updated.", "success")
    except ValueError as ve:
        flash(str(ve), "danger")
    return redirect(url_for("users"))


# ---------- Customers ----------
@app.route("/customers")
@login_required
def customers():
    if not (
        has_permission("customers_full")
        or has_permission("customers_view")
        or has_permission("customers_assigned")
    ):
        abort(403)
    if has_permission("customers_assigned"):
        rows = execute_query(
            """SELECT * FROM customers WHERE created_by=%s ORDER BY created_at DESC""",
            (current_user.id,), fetch=True,
        ) or []
    else:
        rows = execute_query("SELECT * FROM customers ORDER BY created_at DESC", fetch=True) or []
    return render_template("customers.html", customers=rows)

@app.route("/customers/add", methods=["GET", "POST"])
@login_required
def add_customer():
    if not has_permission("customers_full"):
        abort(403)
    if request.method == "POST":
        try:
            row = _extract_customer_form(request.form)
            columns = [
                "customer_id", "gender", "senior_citizen", "partner", "dependents",
                "tenure", "phone_service", "multiple_lines", "internet_service",
                "online_security", "online_backup", "device_protection", "tech_support",
                "streaming_tv", "streaming_movies", "contract", "paperless_billing",
                "payment_method", "monthly_charges", "total_charges", "created_by",
            ]
            values = [row[c] for c in columns[:-1]] + [current_user.id]
            placeholders = ",".join(["%s"] * len(columns))
            sql = f"INSERT INTO customers ({','.join(columns)}) VALUES ({placeholders})"
            app.logger.info(
                "add_customer: %d columns, %d values, customer=%s",
                len(columns), len(values), row["customer_id"],
            )
            execute_query(sql, tuple(values), commit=True)
            audit("CUSTOMER_ADD", f"Added customer {row['customer_id']}.")
            flash("Customer added successfully.", "success")
            return redirect(url_for("customers"))
        except ValueError as ve:
            flash(str(ve), "danger")
        except Exception as e:
            app.logger.exception("add_customer failed")
            flash(f"Could not add customer: {e}", "danger")
    return render_template("add_customer.html")

@app.route("/customers/<int:cid>/edit", methods=["GET", "POST"])
@login_required
def edit_customer(cid):
    if not has_permission("customers_full"):
        abort(403)
    existing = execute_query("SELECT * FROM customers WHERE id=%s", (cid,), fetchone=True)
    if not existing:
        abort(404)
    if request.method == "POST":
        try:
            row = _extract_customer_form(request.form, skip_customer_id=True)
            columns = [
                "gender", "senior_citizen", "partner", "dependents",
                "tenure", "phone_service", "multiple_lines", "internet_service",
                "online_security", "online_backup", "device_protection", "tech_support",
                "streaming_tv", "streaming_movies", "contract", "paperless_billing",
                "payment_method", "monthly_charges", "total_charges",
            ]
            values = [row[c] for c in columns] + [cid]
            assignments = ",".join(f"{c}=%s" for c in columns)
            sql = f"UPDATE customers SET {assignments} WHERE id=%s"
            app.logger.info("edit_customer: %d assignments + id", len(columns))
            execute_query(sql, tuple(values), commit=True)
            audit("CUSTOMER_UPDATE", f"Updated customer id={cid}.")
            flash("Customer updated.", "success")
            return redirect(url_for("customers"))
        except ValueError as ve:
            flash(str(ve), "danger")
        except Exception as e:
            app.logger.exception("edit_customer failed")
            flash(f"Could not update customer: {e}", "danger")
    return render_template("edit_customer.html", customer=existing)  


@app.route("/customers/<int:cid>/delete", methods=["POST"])
@login_required
@permission_required("customers_full")
def delete_customer(cid):
    execute_query("DELETE FROM customers WHERE id=%s", (cid,), commit=True)
    audit("CUSTOMER_DELETE", f"Deleted customer id={cid}.")
    flash("Customer deleted.", "success")
    return redirect(url_for("customers"))


def _extract_customer_form(form, skip_customer_id=False):
    """
    Parse the customer form into a dict keyed by column name.

    Returns 20 keys when skip_customer_id=False (customer_id + 19 attributes),
    and 19 keys when skip_customer_id=True (attributes only, for UPDATE).

    The INSERT and UPDATE routes build their SQL from the keys this returns,
    so placeholder-count mismatches are structurally impossible.
    """
    row = {}

    if not skip_customer_id:
        cid = sanitize_string(form.get("customer_id", ""), 50)
        if not cid:
            raise ValueError("Customer ID is required.")
        row["customer_id"] = cid

    gender = form.get("gender")
    if gender not in ("Male", "Female"):
        raise ValueError("Invalid gender.")
    row["gender"] = gender

    senior_raw = form.get("senior_citizen", "0")
    row["senior_citizen"] = 1 if str(senior_raw) in ("1", "on", "yes", "Yes") else 0

    for name in ("partner", "dependents"):
        v = form.get(name, "No")
        row[name] = v if v in ("Yes", "No") else "No"

    tenure = parse_int(form.get("tenure"), "Tenure")
    if tenure < 0 or tenure > 100:
        raise ValueError("Tenure must be between 0 and 100.")
    row["tenure"] = tenure

    phone = form.get("phone_service", "Yes")
    row["phone_service"] = phone if phone in ("Yes", "No") else "Yes"

    row["multiple_lines"] = form.get("multiple_lines", "No")
    row["internet_service"] = form.get("internet_service", "DSL")
    row["online_security"] = form.get("online_security", "No")
    row["online_backup"] = form.get("online_backup", "No")
    row["device_protection"] = form.get("device_protection", "No")
    row["tech_support"] = form.get("tech_support", "No")
    row["streaming_tv"] = form.get("streaming_tv", "No")
    row["streaming_movies"] = form.get("streaming_movies", "No")
    row["contract"] = form.get("contract", "Month-to-month")

    paperless = form.get("paperless_billing", "No")
    row["paperless_billing"] = paperless if paperless in ("Yes", "No") else "No"

    row["payment_method"] = form.get("payment_method", "Electronic check")

    monthly = parse_float(form.get("monthly_charges"), "Monthly Charges")
    if monthly < 0:
        raise ValueError("Monthly Charges must be non-negative.")
    row["monthly_charges"] = monthly

    total = parse_float(form.get("total_charges"), "Total Charges")
    if total < 0:
        raise ValueError("Total Charges must be non-negative.")
    row["total_charges"] = total

    return row


# ---------- Prediction ----------
@app.route("/predict", methods=["GET", "POST"])
@login_required
@permission_required("predict")
def predict():
    if request.method == "POST":
        try:
            customer_pk = parse_int(request.form.get("customer_pk"), "Customer")
            row = execute_query("SELECT * FROM customers WHERE id=%s", (customer_pk,), fetchone=True)
            if not row:
                raise ValueError("Customer not found.")

            form = {
                "gender": row["gender"],
                "senior_citizen": row["senior_citizen"],
                "partner": row["partner"],
                "dependents": row["dependents"],
                "tenure": row["tenure"],
                "phone_service": row["phone_service"],
                "multiple_lines": row["multiple_lines"],
                "internet_service": row["internet_service"],
                "online_security": row["online_security"],
                "online_backup": row["online_backup"],
                "device_protection": row["device_protection"],
                "tech_support": row["tech_support"],
                "streaming_tv": row["streaming_tv"],
                "streaming_movies": row["streaming_movies"],
                "contract": row["contract"],
                "paperless_billing": row["paperless_billing"],
                "payment_method": row["payment_method"],
                "monthly_charges": row["monthly_charges"],
                "total_charges": row["total_charges"],
            }
            X = dataframe_from_form(form)
            bundle = get_model()
            proba = float(bundle["pipeline"].predict_proba(X)[0, 1])
            label = (
                "Likely to Churn"
                if proba >= Config.CHURN_DECISION_THRESHOLD
                else "Likely to Stay"
            )
            risk = classify_risk(proba)
            action = retention_action(risk)

            pred_id = execute_query(
                """INSERT INTO predictions (customer_id, churn_probability, prediction_label,
                    risk_level, retention_action, model_used, predicted_by)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (customer_pk, proba, label, risk, action, bundle["name"], current_user.id),
                commit=True,
            )
            execute_query(
                """INSERT INTO prediction_history (prediction_id, customer_id, churn_probability,
                    prediction_label, risk_level, model_used, predicted_by)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (pred_id, customer_pk, proba, label, risk, bundle["name"], current_user.id),
                commit=True,
            )
            audit("PREDICT", f"Prediction for customer id={customer_pk}, proba={proba:.4f}")
            return render_template(
                "prediction_result.html",
                customer=row, probability=round(proba * 100, 2),
                label=label, risk=risk, action=action,
                model=bundle["name"],
            )
        except ValueError as ve:
            flash(str(ve), "danger")
        except Exception as e:
            flash(f"Prediction failed: {e}", "danger")

    customers_list = execute_query(
        "SELECT id, customer_id FROM customers ORDER BY customer_id", fetch=True
    ) or []
    return render_template("predict.html", customers=customers_list)


@app.route("/prediction-history")
@login_required
def prediction_history():
    if not (
        has_permission("history_full")
        or has_permission("history_view")
        or has_permission("history_assigned")
    ):
        abort(403)
    if has_permission("history_assigned"):
        rows = execute_query(
            """SELECT ph.*, c.customer_id AS customer_code
               FROM prediction_history ph JOIN customers c ON ph.customer_id=c.id
               WHERE c.created_by=%s ORDER BY ph.snapshot_at DESC""",
            (current_user.id,), fetch=True,
        ) or []
    else:
        rows = execute_query(
            """SELECT ph.*, c.customer_id AS customer_code
               FROM prediction_history ph JOIN customers c ON ph.customer_id=c.id
               ORDER BY ph.snapshot_at DESC""",
            fetch=True,
        ) or []
    return render_template("prediction_history.html", history=rows)


# ---------- Reports ----------
@app.route("/reports")
@login_required
def reports():
    if not (
        has_permission("reports_full")
        or has_permission("reports_view")
        or has_permission("reports_limited")
    ):
        abort(403)
    rows = execute_query(
        """SELECT p.id, c.customer_id, p.churn_probability, p.prediction_label,
                  p.risk_level, p.retention_action, p.model_used, p.created_at
           FROM predictions p JOIN customers c ON p.customer_id=c.id
           ORDER BY p.created_at DESC""",
        fetch=True,
    ) or []
    return render_template("reports.html", rows=rows)


@app.route("/reports/download")
@login_required
def download_report():
    if not (
        has_permission("reports_full")
        or has_permission("reports_view")
        or has_permission("reports_limited")
    ):
        abort(403)
    rows = execute_query(
        """SELECT c.customer_id, p.churn_probability, p.prediction_label,
                  p.risk_level, p.retention_action, p.model_used, p.created_at
           FROM predictions p JOIN customers c ON p.customer_id=c.id
           ORDER BY p.created_at DESC""",
        fetch=True,
    ) or []
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "CustomerID", "ChurnProbability", "Prediction", "RiskLevel",
        "RetentionAction", "ModelUsed", "CreatedAt",
    ])
    for r in rows:
        writer.writerow([
            r["customer_id"], r["churn_probability"], r["prediction_label"],
            r["risk_level"], r["retention_action"], r["model_used"], r["created_at"],
        ])
    buf.seek(0)
    return send_file(
        io.BytesIO(buf.getvalue().encode("utf-8")),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"churn_report_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}.csv",
    )


# ---------- Model evaluation ----------
@app.route("/model-evaluation")
@login_required
@permission_required("model_eval")
def model_evaluation():
    bundle = get_model()
    info = {
        "active_model": bundle["name"],
        "note": "Metrics are produced by training via model/train_model.py and stored in the console output.",
    }
    metrics_rows = execute_query(
        "SELECT model_used, COUNT(*) AS c FROM predictions GROUP BY model_used ORDER BY c DESC",
        fetch=True,
    ) or []
    return render_template("model_evaluation.html", info=info, metrics=metrics_rows)


# ---------- Audit logs ----------
@app.route("/audit-logs")
@login_required
def audit_logs():
    if not (has_permission("audit_full") or has_permission("audit_limited")):
        abort(403)
    rows = execute_query(
        """SELECT al.id, al.action, al.details, al.ip_address, al.created_at,
                  a.username
           FROM audit_logs al LEFT JOIN admins a ON al.admin_id=a.id
           ORDER BY al.created_at DESC LIMIT 500""",
        fetch=True,
    ) or []
    return render_template("audit_logs.html", logs=rows)


# ---------- Follow-ups ----------
@app.route("/customers/<int:cid>/followup", methods=["POST"])
@login_required
@permission_required("followup_full", any_of=True)
def add_followup(cid):
    try:
        activity = sanitize_string(request.form.get("activity", ""), 255)
        notes = sanitize_string(request.form.get("notes", ""), 1000)
        if not activity:
            raise ValueError("Activity is required.")
        execute_query(
            "INSERT INTO follow_ups (customer_id, officer_id, activity, notes) VALUES (%s,%s,%s,%s)",
            (cid, current_user.id, activity, notes), commit=True,
        )
        audit("FOLLOWUP_ADD", f"Follow-up for customer id={cid}")
        flash("Follow-up recorded.", "success")
    except ValueError as ve:
        flash(str(ve), "danger")
    return redirect(request.referrer or url_for("dashboard"))


# ---------- Error handlers ----------
@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="Access denied."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="Page not found."), 404


@app.errorhandler(500)
def server_error(_):
    return render_template("error.html", code=500, message="Internal server error."), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)