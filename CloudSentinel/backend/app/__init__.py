
import os
import sqlite3
import uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, send_from_directory, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY", "change-this-demo-secret-before-deployment"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
DATABASE = os.path.join(BASE_DIR, "cloudsentinel.db")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {"pdf", "txt", "png", "jpg", "jpeg", "csv", "docx"}

# ---------------- DATABASE ----------------

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    db = get_db()

    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'user'
    );

    CREATE TABLE IF NOT EXISTS records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        owner_id INTEGER NOT NULL,
        visibility TEXT DEFAULT 'private',
        created_at TEXT NOT NULL,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS activity_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        activity TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    """)

    db.commit()
    db.close()


def log_activity(user_id, activity, status="SUCCESS"):
    db = get_db()
    db.execute(
        """INSERT INTO activity_logs
           (user_id, activity, status, created_at)
           VALUES (?, ?, ?, ?)""",
        (user_id, activity, status, datetime.now().isoformat())
    )
    db.commit()
    db.close()


def create_alert(message, level="HIGH"):
    db = get_db()
    db.execute(
        "INSERT INTO alerts (message, risk_level, created_at) VALUES (?, ?, ?)",
        (message, level, datetime.now().isoformat())
    )
    db.commit()
    db.close()


# ---------------- ACCESS CONTROL ----------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            abort(403)

        return function(*args, **kwargs)
    return wrapper


# ---------------- SECURITY ANALYSIS ----------------

def calculate_risk():
    db = get_db()

    since = (datetime.now() - timedelta(hours=24)).isoformat()

    public_count = db.execute(
        "SELECT COUNT(*) FROM records WHERE visibility='public'"
    ).fetchone()[0]

    failed_count = db.execute(
        """SELECT COUNT(*) FROM activity_logs
           WHERE status='FAILED' AND created_at >= ?""",
        (since,)
    ).fetchone()[0]

    blocked_count = db.execute(
        """SELECT COUNT(*) FROM activity_logs
           WHERE status='BLOCKED' AND created_at >= ?""",
        (since,)
    ).fetchone()[0]

    db.close()

    score = (
        min(public_count * 20, 40)
        + min(failed_count * 8, 40)
        + min(blocked_count * 10, 20)
    )

    score = min(score, 100)

    if score <= 20:
        level = "LOW"
    elif score <= 50:
        level = "MEDIUM"
    elif score <= 80:
        level = "HIGH"
    else:
        level = "CRITICAL"

    return score, level


def check_failed_logins():
    db = get_db()
    since = (datetime.now() - timedelta(hours=24)).isoformat()

    count = db.execute(
        """SELECT COUNT(*) FROM activity_logs
           WHERE activity='Failed login' AND created_at >= ?""",
        (since,)
    ).fetchone()[0]

    recent_alert = db.execute(
        """SELECT id FROM alerts
           WHERE message='Repeated failed login attempts detected'
           AND created_at >= ?""",
        (since,)
    ).fetchone()

    db.close()

    if count >= 3 and not recent_alert:
        create_alert(
            "Repeated failed login attempts detected",
            "HIGH"
        )


# ---------------- AUTHENTICATION ----------------

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        if not name or not email or len(password) < 8:
            flash("Enter valid details and a password of at least 8 characters.")
            return redirect(url_for("register"))

        db = get_db()

        try:
            db.execute(
                """INSERT INTO users (name, email, password, role)
                   VALUES (?, ?, ?, 'user')""",
                (name, email, generate_password_hash(password))
            )
            db.commit()
            flash("Registration successful. Please log in.")

        except sqlite3.IntegrityError:
            flash("This email is already registered.")

        finally:
            db.close()

        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE email=?",
            (email,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            log_activity(user["id"], "Successful login")
            return redirect(url_for("dashboard"))

        log_activity(
            user["id"] if user else None,
            "Failed login",
            "FAILED"
        )
        check_failed_logins()

        flash("Invalid email or password.")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    log_activity(session["user_id"], "Logout")
    session.clear()
    return redirect(url_for("login"))


# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()

    if session["role"] == "admin":
        users = db.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        records = db.execute(
            "SELECT COUNT(*) FROM records"
        ).fetchone()[0]
    else:
        users = 1
        records = db.execute(
            "SELECT COUNT(*) FROM records WHERE owner_id=?",
            (session["user_id"],)
        ).fetchone()[0]

    activities = db.execute(
        """SELECT activity, status, created_at
           FROM activity_logs ORDER BY id DESC LIMIT 8"""
    ).fetchall()

    alerts_count = db.execute(
        "SELECT COUNT(*) FROM alerts"
    ).fetchone()[0]

    db.close()

    score, level = calculate_risk()

    return render_template(
        "dashboard.html",
        users=users,
        records=records,
        activities=activities,
        alerts_count=alerts_count,
        score=score,
        level=level
    )


# ---------------- RECORD MANAGEMENT ----------------

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


@app.route("/records", methods=["GET", "POST"])
@login_required
def records():
    if request.method == "POST":
        file = request.files.get("file")
        visibility = request.form.get("visibility", "private")

        if not file or not file.filename:
            flash("Please select a file.")
            return redirect(url_for("records"))

        if visibility not in ("private", "public"):
            abort(400)

        if not allowed_file(file.filename):
            flash("File type is not allowed.")
            return redirect(url_for("records"))

        original_name = secure_filename(file.filename)
        stored_name = uuid.uuid4().hex + "_" + original_name

        file.save(os.path.join(UPLOAD_FOLDER, stored_name))

        db = get_db()
        db.execute(
            """INSERT INTO records
               (filename, stored_name, owner_id, visibility, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (
                original_name,
                stored_name,
                session["user_id"],
                visibility,
                datetime.now().isoformat()
            )
        )
        db.commit()
        db.close()

        log_activity(session["user_id"], "Record uploaded")

        if visibility == "public":
            create_alert("A record was marked public", "MEDIUM")

        flash("Record uploaded successfully.")
        return redirect(url_for("records"))

    db = get_db()

    if session["role"] == "admin":
        all_records = db.execute(
            """SELECT records.*, users.name AS owner
               FROM records JOIN users ON records.owner_id=users.id
               ORDER BY records.id DESC"""
        ).fetchall()
    else:
        all_records = db.execute(
            """SELECT records.*, users.name AS owner
               FROM records JOIN users ON records.owner_id=users.id
               WHERE records.owner_id=? OR records.visibility='public'
               ORDER BY records.id DESC""",
            (session["user_id"],)
        ).fetchall()

    db.close()

    return render_template("records.html", records=all_records)


@app.route("/download/<int:record_id>")
@login_required
def download(record_id):
    db = get_db()
    record = db.execute(
        "SELECT * FROM records WHERE id=?",
        (record_id,)
    ).fetchone()
    db.close()

    if not record:
        abort(404)

    allowed = (
        session["role"] == "admin"
        or record["owner_id"] == session["user_id"]
        or record["visibility"] == "public"
    )

    if not allowed:
        log_activity(
            session["user_id"],
            "Blocked record download",
            "BLOCKED"
        )
        create_alert("Unauthorized record access attempt", "HIGH")
        abort(403)

    log_activity(session["user_id"], "Record downloaded")

    return send_from_directory(
        UPLOAD_FOLDER,
        record["stored_name"],
        as_attachment=True,
        download_name=record["filename"]
    )


# ---------------- ACTIVITY AND ALERTS ----------------

@app.route("/activity")
@login_required
def activity():
    db = get_db()

    if session["role"] == "admin":
        logs = db.execute(
            """SELECT activity_logs.*, users.name
               FROM activity_logs
               LEFT JOIN users ON activity_logs.user_id=users.id
               ORDER BY activity_logs.id DESC"""
        ).fetchall()
    else:
        logs = db.execute(
            """SELECT activity_logs.*, users.name
               FROM activity_logs
               LEFT JOIN users ON activity_logs.user_id=users.id
               WHERE activity_logs.user_id=?
               ORDER BY activity_logs.id DESC""",
            (session["user_id"],)
        ).fetchall()

    db.close()
    return render_template("alerts.html", logs=logs, alerts=[])


@app.route("/alerts")
@login_required
@admin_required
def alerts():
    db = get_db()
    alert_list = db.execute(
        "SELECT * FROM alerts ORDER BY id DESC"
    ).fetchall()
    db.close()

    return render_template(
        "alerts.html",
        logs=[],
        alerts=alert_list
    )


# ---------------- ADMIN USER MANAGEMENT ----------------

@app.route("/users")
@login_required
@admin_required
def users():
    db = get_db()
    user_list = db.execute(
        "SELECT id, name, email, role FROM users ORDER BY id"
    ).fetchall()
    db.close()

    return render_template("dashboard.html",
                           users=user_list,
                           records=0,
                           activities=[],
                           alerts_count=0,
                           score=0,
                           level="LOW")


@app.errorhandler(403)
def forbidden(error):
    return "Access denied: you are not authorized.", 403


@app.errorhandler(413)
def file_too_large(error):
    return "File exceeds the 10 MB upload limit.", 413


if __name__ == "__main__":
    initialize_database()
    app.run(debug=True)
