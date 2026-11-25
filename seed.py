"""Run this once after executing database/customer_churn.sql.
Creates the first Super Administrator account. Change credentials before running."""

from werkzeug.security import generate_password_hash
from database.db_connection import execute_query
from utils.helpers import validate_username, validate_email, validate_password

SUPER_ADMIN = {
    "full_name": "System Administrator",
    "username": "superadmin",
    "email": "superadmin@example.com",
    "password": "ChangeMe@2024",
}


def main():
    validate_username(SUPER_ADMIN["username"])
    validate_email(SUPER_ADMIN["email"])
    validate_password(SUPER_ADMIN["password"])

    exists = execute_query(
        "SELECT id FROM admins WHERE username=%s", (SUPER_ADMIN["username"],), fetchone=True
    )
    if exists:
        print("Super administrator already exists.")
        return

    role = execute_query("SELECT id FROM roles WHERE name=%s", ("super_admin",), fetchone=True)
    if not role:
        raise SystemExit("Roles not found. Run database/customer_churn.sql first.")

    execute_query(
        """INSERT INTO admins (full_name, username, email, password_hash, role_id)
           VALUES (%s,%s,%s,%s,%s)""",
        (
            SUPER_ADMIN["full_name"], SUPER_ADMIN["username"],
            SUPER_ADMIN["email"], generate_password_hash(SUPER_ADMIN["password"]),
            role["id"],
        ),
        commit=True,
    )
    print("Super administrator created successfully.")
    print(f"Username: {SUPER_ADMIN['username']}")


if __name__ == "__main__":
    main()