"""
сentral configuration for the hardened app.
"""

import os
import secrets

DB = "hardened.db"

SESSION_COOKIE_HTTPONLY = True          # js cannot read the cookie (anti-XSS theft)
SESSION_COOKIE_SAMESITE = "Lax"         # cookie не отправляется на чужие сайты
# in real HTTPS deployment this should be True. left False so the local demo works
SESSION_COOKIE_SECURE = False
SESSION_TIMEOUT_MINUTES = 5


MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

MIN_PASSWORD_LENGTH = 10


def load_secret_key():
    env_key = os.environ.get("BANK_SECRET_KEY")
    if env_key:
        return env_key
    path = "secret_key.txt"
    if os.path.exists(path):
        with open(path) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w") as f:
        f.write(key)
    return key
