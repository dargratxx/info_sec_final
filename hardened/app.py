"""
this is the main deliverable. Every route applies the security controls that
the vulnerable version lacked.
"""

import os
import sqlite3
from datetime import timedelta

from flask import (Flask, request, session, redirect, url_for,
                   render_template, flash, abort)

import config
import security as sec

app = Flask(__name__)


app.secret_key = config.load_secret_key() #ключ берётся случайный из конфига.
app.config.update(
    SESSION_COOKIE_HTTPONLY=config.SESSION_COOKIE_HTTPONLY,
    SESSION_COOKIE_SAMESITE=config.SESSION_COOKIE_SAMESITE,
    SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=config.SESSION_TIMEOUT_MINUTES),
) #cookie недоступны из js, не шлётся на чужие сайты, сессия истекает по таймауту


def db():
    conn = sqlite3.connect(config.DB)
    conn.row_factory = sqlite3.Row
    return conn

@app.context_processor
def inject_csrf():
    return {"csrf_token": sec.get_csrf_token}

@app.after_request
def add_headers(response):
    return sec.apply_security_headers(response) #добавляет защитные заголовки на любую страницу

@app.before_request
def make_session_permanent():
    session.permanent = True #включает отсчёт таймаута сессии



@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        sec.check_csrf() #проверяет CSRF-токен
        username = request.form["username"].strip()
        password = request.form["password"]

        conn = db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,) # ? это placeholder, вместо которого база подставляет значение, не выполняя его как часть SQL-команды как это было в vulnerable
        ).fetchone()

        if user and sec.is_locked(user):
            sec.log_login_attempt(conn, username, False) #спустя несколько неудачных попыток блок, и вход отклоняется даже с верным паролем
            conn.close()
            flash("Account temporarily locked. Try again later.")
            return render_template("login.html") 

        if user and sec.verify_password(user["password_hash"], password): #сравнивает с хешем, а не с текстом
            sec.reset_failures(conn, user["id"])
            sec.log_login_attempt(conn, username, True)
            sec.audit(conn, user["id"], "login_success")
            conn.close()
            session.clear() #защита от фиксации сессии
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))
        if user:
            sec.register_failure(conn, user)
        sec.log_login_attempt(conn, username, False)
        conn.close()
        flash("Invalid username or password.")
        return render_template("login.html")

    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = db()
    acct = conn.execute(
        "SELECT balance FROM accounts WHERE user_id = ?", (session["user_id"],)
    ).fetchone()
    conn.close()
    return render_template("dashboard.html",
                           username=session["username"],
                           balance=acct["balance"])


@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        sec.check_csrf()  
        to_user = request.form["to_user"].strip()

        #сумма проверяется
        try:
            amount = float(request.form["amount"])
        except (ValueError, KeyError):
            flash("Amount must be a number.")
            return render_template("transfer.html")
        if amount <= 0:
            flash("Amount must be positive.")
            return render_template("transfer.html")

        conn = db()
        try:
            sender = conn.execute(
                "SELECT balance FROM accounts WHERE user_id = ?",
                (session["user_id"],),
            ).fetchone()
            recipient = conn.execute(
                "SELECT a.id FROM accounts a "
                "JOIN users u ON u.id = a.user_id WHERE u.username = ?",
                (to_user,),
            ).fetchone()

            if recipient is None:
                flash("Recipient not found.")
                return render_template("transfer.html")
            if sender["balance"] < amount:
                flash("Insufficient funds.")
                return render_template("transfer.html") #нельзя перевести больше, чем есть

            conn.execute(
                "UPDATE accounts SET balance = balance - ? WHERE user_id = ?",
                (amount, session["user_id"]),
            )
            conn.execute(
                "UPDATE accounts SET balance = balance + ? WHERE id = ?",
                (amount, recipient["id"]),
            )
            sec.audit(conn, session["user_id"], "transfer",
                      f"{amount} -> {to_user}")
            conn.commit()
            flash(f"Sent {amount:.2f} to {to_user}.")
        except Exception:
            conn.rollback()
            flash("Transfer failed.") #списание и начисление идут вместе иначе роллбэк
        finally:
            conn.close()
        return render_template("transfer.html")

    return render_template("transfer.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def init_db():
    conn = sqlite3.connect(config.DB)
    with open("schema.sql") as f:
        conn.executescript(f.read())
    demo = [("alice", "Password123!", 5000), ("bob", "Qwerty12345", 1200)]
    for username, pw, balance in demo:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, sec.hash_password(pw)), #создает юзеров с хэшированными паролями, а не с текстом
        )
        uid = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO accounts (user_id, balance) VALUES (?, ?)", (uid, balance)
        )
    conn.commit()
    conn.close()
    print("Initialized hardened.db (users: alice / Password123!, bob / Qwerty12345)")


if __name__ == "__main__":
    if not os.path.exists(config.DB):
        init_db()
    app.run(port=5002, debug=True)
