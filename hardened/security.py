"""
reusable security helpers for the hardened banking app.
"""

import secrets
from datetime import datetime, timedelta, timezone

from flask import session, request, abort
from werkzeug.security import generate_password_hash, check_password_hash

import config

def hash_password(plain: str) -> str:
    return generate_password_hash(plain) #хеш с солью


def verify_password(stored_hash: str, plain: str) -> bool:
    return check_password_hash(stored_hash, plain) #ароверяет введённый пароль против хранимого хеша


def password_is_strong(plain: str) -> bool:
    if len(plain) < config.MIN_PASSWORD_LENGTH:
        return False
    has_letter = any(c.isalpha() for c in plain)
    has_digit = any(c.isdigit() for c in plain)
    return has_letter and has_digit

def get_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"] #cоздаёт случайный токен и хранит в сессии (если ещё нет), возвращает его


def check_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(submitted, expected):
        abort(403, description="CSRF token missing or invalid")

def _now():
    return datetime.now(timezone.utc)


def is_locked(user_row) -> bool:
    locked_until = user_row["locked_until"]
    if not locked_until:
        return False
    return _now() < datetime.fromisoformat(locked_until)


def register_failure(conn, user_row):
    new_count = user_row["failed_count"] + 1
    locked_until = None
    if new_count >= config.MAX_FAILED_ATTEMPTS:
        locked_until = (_now() + timedelta(minutes=config.LOCKOUT_MINUTES)).isoformat()
    conn.execute(
        "UPDATE users SET failed_count = ?, locked_until = ? WHERE id = ?",
        (new_count, locked_until, user_row["id"]),
    )
    conn.commit()


def reset_failures(conn, user_id):
    conn.execute(
        "UPDATE users SET failed_count = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )
    conn.commit()


def log_login_attempt(conn, username, success):
    conn.execute(
        "INSERT INTO login_attempts (username, ip, success, ts) VALUES (?, ?, ?, ?)",
        (username, request.remote_addr, 1 if success else 0, _now().isoformat()),
    )
    conn.commit()


def audit(conn, user_id, action, detail=""):
    conn.execute(
        "INSERT INTO audit_log (user_id, action, detail, ip, ts) VALUES (?, ?, ?, ?, ?)",
        (user_id, action, detail, request.remote_addr, _now().isoformat()),
    )
    conn.commit()


def apply_security_headers(response):
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'" #защита от XSS
    response.headers["X-Frame-Options"] = "DENY" #предотвращает кликджекинг
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
