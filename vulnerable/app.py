"""
this file is INTENTIONALLY INSECURE. it exists only to demonstrate the
weaknesses that the hardened version fixes. do NOT deploy this anywhere.
"""

import sqlite3
from flask import Flask, request, session, redirect, url_for, render_template

app = Flask(__name__)
app.secret_key = "123456"          # хардкод, легко угадать и подделать сессию
DB = "vulnerable.db"


def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        query = (
            "SELECT * FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"     # данные не отделены от запроса, может запустить без пароля(' OR '1'='1' --)
        )
        conn = db()
        row = conn.execute(query).fetchone()
        conn.close()

        if row:
            session["user_id"] = row["id"]
            session["username"] = row["username"]
            return redirect(url_for("dashboard"))
        error = "Invalid credentials"
    return render_template("login.html", error=error)


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = db()
    acct = conn.execute(
        "SELECT balance FROM accounts WHERE user_id = " + str(session["user_id"])
    ).fetchone()
    conn.close()
    return render_template("dashboard.html",
                           username=session["username"],
                           balance=acct["balance"])


@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if "user_id" not in session:
        return redirect(url_for("login"))
    message = None
    if request.method == "POST":
        # нет CSRF-токена
        to_user = request.form["to_user"]
        amount = float(request.form["amount"])   # сумма никак не проверяется, нет проверки баланса

        conn = db()
        #не проверяется деньги спишутся, но не дойдут при сбое
       
        conn.execute(
            f"UPDATE accounts SET balance = balance - {amount} " #SQL-инъекция
            f"WHERE user_id = {session['user_id']}"
        )
        conn.execute(
            "UPDATE accounts SET balance = balance + ? "
            "WHERE user_id = (SELECT id FROM users WHERE username = ?)",
            (amount, to_user),
        )
        conn.commit()
        conn.close()
        message = f"Sent {amount} to {to_user}"
    return render_template("transfer.html", message=message)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    import os
    if not os.path.exists(DB):
        conn = sqlite3.connect(DB)
        with open("schema.sql") as f:
            conn.executescript(f.read())
        conn.close()
        print("Initialized vulnerable.db")
    app.run(port=5001, debug=True)
