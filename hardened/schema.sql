-- Hardened version schema.
-- Passwords are NEVER stored here in plaintext — only salted hashes.

DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS audit_log;

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,          -- salted hash (scrypt/pbkdf2), never plaintext
    failed_count  INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT                     -- ISO timestamp; NULL = not locked
);

CREATE TABLE accounts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id  INTEGER NOT NULL,
    balance  REAL NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Every login attempt is recorded (for the Simple IDS / audit requirement).
CREATE TABLE login_attempts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    username  TEXT,
    ip        TEXT,
    success   INTEGER NOT NULL,           -- 1 = success, 0 = failure
    ts        TEXT NOT NULL               -- ISO timestamp
);

-- Audit trail for sensitive actions (logins, transfers).
CREATE TABLE audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action  TEXT NOT NULL,
    detail  TEXT,
    ip      TEXT,
    ts      TEXT NOT NULL
);
