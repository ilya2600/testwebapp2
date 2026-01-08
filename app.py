import os
import sqlite3
from contextlib import contextmanager
from flask import Flask, request, jsonify, render_template, session, redirect
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]

DB_PATH = os.environ.get("DATABASE_PATH", "notes.db")


@contextmanager
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                text TEXT NOT NULL
            )
        """)

        # create default admin if none exists
        cur = db.execute("SELECT COUNT(*) FROM users")
        if cur.fetchone()[0] == 0:
            db.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?,?,?)",
                ("admin", generate_password_hash("password"), "admin")
            )


init_db()


def login_required():
    return "user_id" in session


def admin_required():
    return session.get("role") == "admin"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        data = request.form
        with get_db() as db:
            user = db.execute(
                "SELECT id, password_hash, role FROM users WHERE username=?",
                (data["username"],)
            ).fetchone()

        if user and check_password_hash(user["password_hash"], data["password"]):
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            return redirect("/")

        return "Invalid credentials", 403

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/")
def index():
    if not login_required():
        return redirect("/login")
    return render_template("index.html")

@app.route("/admin")
def admin_panel():
    if not admin_required():
        return "Admin only!", 403
    return render_template("admin.html")


@app.route("/admin/users", methods=["POST"])
def add_user():
    if not admin_required():
        return "forbidden", 403

    data = request.json
    with get_db() as db:
        db.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?,?,?)",
            (
                data["username"],
                generate_password_hash(data["password"]),
                data["role"]
            )
        )
    return {"status": "ok"}


@app.route("/notes", methods=["GET"])
def get_notes():
    if not login_required():
        return jsonify({"error": "unauthorized"}), 401

    with get_db() as db:
        notes = db.execute("SELECT * FROM notes").fetchall()
    return jsonify([dict(n) for n in notes])


@app.route("/notes", methods=["POST"])
def add_note():
    if not login_required():
        return jsonify({"error": "unauthorized"}), 401

    data = request.json
    with get_db() as db:
        db.execute("INSERT INTO notes (text) VALUES (?)", (data["text"],))
    return {"status": "ok"}


@app.route("/notes/<int:id>", methods=["PUT"])
def update_note(id):
    if not login_required():
        return jsonify({"error": "unauthorized"}), 401

    data = request.json
    with get_db() as db:
        db.execute("UPDATE notes SET text=? WHERE id=?", (data["text"], id))
    return {"status": "ok"}


@app.route("/notes/<int:id>", methods=["DELETE"])
def delete_note(id):
    if not login_required():
        return jsonify({"error": "unauthorized"}), 401

    with get_db() as db:
        db.execute("DELETE FROM notes WHERE id=?", (id,))
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(debug=True)
