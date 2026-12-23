import os
import sqlite3
import secrets
from datetime import datetime
from functools import wraps
from flask import (
    Flask, request, redirect, url_for, session, flash,
    render_template_string, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", BASE_DIR)
os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "employee_work.db")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}

# ---------------- DATABASE ----------------

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        full_name TEXT NOT NULL,
        employee_id TEXT UNIQUE,
        role TEXT NOT NULL CHECK(role IN ('owner','worker')),
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS attendance (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        worker_id INTEGER NOT NULL,
        attendance_date TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('Present','Absent','Leave')),
        updated_at TEXT NOT NULL,
        updated_by INTEGER NOT NULL,
        UNIQUE(worker_id, attendance_date),
        FOREIGN KEY(worker_id) REFERENCES users(id),
        FOREIGN KEY(updated_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS works (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        worker_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        location TEXT NOT NULL,
        description TEXT,
        status TEXT NOT NULL DEFAULT 'Pending'
            CHECK(status IN ('Pending','Running','Completed')),
        start_time TEXT,
        completed_time TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(worker_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS work_updates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        work_id INTEGER NOT NULL,
        worker_id INTEGER NOT NULL,
        note TEXT,
        photo TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(work_id) REFERENCES works(id),
        FOREIGN KEY(worker_id) REFERENCES users(id)
    );
    """)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    owner = conn.execute("SELECT id FROM users WHERE username='owner'").fetchone()
    if not owner:
        conn.execute(
            """INSERT INTO users
            (username,password_hash,full_name,employee_id,role,created_at)
            VALUES (?,?,?,?,?,?)""",
            ("owner", generate_password_hash("owner123"),
             "Owner", "OWNER001", "owner", now)
        )

    worker = conn.execute("SELECT id FROM users WHERE username='worker1'").fetchone()
    if not worker:
        conn.execute(
            """INSERT INTO users
            (username,password_hash,full_name,employee_id,role,created_at)
            VALUES (?,?,?,?,?,?)""",
            ("worker1", generate_password_hash("worker123"),
             "Demo Worker", "EMP001", "worker", now)
        )

    conn.commit()
    conn.close()

# ---------------- HELPERS ----------------

def now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def today():
    return datetime.now().strftime("%Y-%m-%d")

def day_name(date_string):
    try:
        return datetime.strptime(date_string, "%Y-%m-%d").strftime("%A")
    except ValueError:
        return ""

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = db()
    user = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
    conn.close()
    return user

def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login"))
            if role and user["role"] != role:
                flash("You do not have permission for this page.", "danger")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

# ---------------- UI ----------------

BASE_HTML = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} - Employee Work Management</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:Arial,Helvetica,sans-serif;background:#f4f7fb;color:#18212f}
nav{background:#0f172a;color:#fff;padding:14px 20px;display:flex;gap:14px;align-items:center;justify-content:space-between;flex-wrap:wrap}
nav .brand{font-weight:700;font-size:18px}
nav a{color:#fff;text-decoration:none;margin-left:10px}
.container{max-width:1180px;margin:24px auto;padding:0 16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px}
.card{background:#fff;border-radius:14px;padding:18px;box-shadow:0 3px 15px rgba(15,23,42,.08);margin-bottom:16px}
h1,h2,h3{margin-top:0}
input,select,textarea{width:100%;padding:11px;border:1px solid #cbd5e1;border-radius:9px;margin:6px 0 12px;background:#fff}
button,.btn{display:inline-block;border:0;border-radius:9px;padding:10px 14px;background:#2563eb;color:#fff;text-decoration:none;cursor:pointer}
.btn.secondary{background:#475569}.btn.success{background:#16a34a}.btn.danger{background:#dc2626}.btn.warning{background:#d97706}
table{width:100%;border-collapse:collapse;background:#fff}
th,td{padding:10px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}
.badge{display:inline-block;padding:5px 9px;border-radius:999px;font-size:12px;font-weight:700}
.present,.running{background:#dcfce7;color:#166534}.absent{background:#fee2e2;color:#991b1b}
.leave,.pending{background:#fef3c7;color:#92400e}.completed{background:#dbeafe;color:#1e40af}
.flash{padding:12px;border-radius:9px;background:#e0f2fe;margin-bottom:14px}
.flash.danger{background:#fee2e2;color:#991b1b}
.small{font-size:13px;color:#64748b}
img.work-photo{max-width:260px;width:100%;border-radius:10px;margin-top:8px}
.login{max-width:430px;margin:60px auto}
.stat{font-size:28px;font-weight:700}
form.inline{display:inline}
@media(max-width:650px){th,td{font-size:13px;padding:7px}.container{margin-top:12px}nav{padding:12px}}
</style>
</head>
<body>
<nav>
  <div class="brand">Employee Work Management</div>
  {% if user %}
  <div>
    <span>{{ user['full_name'] }}</span>
    <a href="{{ url_for('dashboard') }}">Dashboard</a>
    {% if user['role']=='owner' %}
      <a href="{{ url_for('employees') }}">Employees</a>
      <a href="{{ url_for('attendance') }}">Attendance</a>
      <a href="{{ url_for('works') }}">Work</a>
    {% else %}
      <a href="{{ url_for('my_attendance') }}">My Attendance</a>
      <a href="{{ url_for('my_work') }}">My Work</a>
    {% endif %}
    <a href="{{ url_for('logout') }}">Logout</a>
  </div>
  {% endif %}
</nav>
<div class="container">
{% with messages=get_flashed_messages(with_categories=true) %}
{% for category,message in messages %}
<div class="flash {{ category }}">{{ message }}</div>
{% endfor %}
{% endwith %}
{{ body|safe }}
</div>
</body>
</html>
"""

def page(title, body, **context):
    return render_template_string(
        BASE_HTML, title=title, body=render_template_string(body, **context),
        user=current_user()
    )

# ---------------- AUTH ----------------

LOGIN_HTML = """
<div class="login card">
<h1>Login</h1>
<p class="small">Owner/Foreman or Worker</p>
<form method="post">
<label>User ID / Username</label>
<input name="username" required autofocus>
<label>Password</label>
<input name="password" type="password" required>
<button type="submit">Login</button>
</form>
<div class="small">
Demo Owner: <b>owner</b> / <b>owner123</b><br>
Demo Worker: <b>worker1</b> / <b>worker123</b>
</div>
</div>
"""

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        conn = db()
        user = conn.execute(
            "SELECT * FROM users WHERE username=? AND active=1", (username,)
        ).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return page("Login", LOGIN_HTML)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ---------------- DASHBOARD ----------------

OWNER_DASH = """
<h1>Owner Dashboard</h1>
<div class="grid">
<div class="card"><div class="small">Total Workers</div><div class="stat">{{ workers }}</div></div>
<div class="card"><div class="small">Today's Present</div><div class="stat">{{ present }}</div></div>
<div class="card"><div class="small">Running Work</div><div class="stat">{{ running }}</div></div>
<div class="card"><div class="small">Completed Work</div><div class="stat">{{ completed }}</div></div>
</div>
<div class="card">
<h2>Today's Attendance</h2>
<table><tr><th>Worker</th><th>ID</th><th>Status</th><th>Updated</th></tr>
{% for row in attendance %}
<tr><td>{{row.full_name}}</td><td>{{row.employee_id}}</td>
<td><span class="badge {{row.status|lower}}">{{row.status}}</span></td>
<td>{{row.updated_at or '-'}}</td></tr>
{% else %}<tr><td colspan="4">No attendance recorded today.</td></tr>{% endfor %}
</table>
</div>
<div class="card">
<h2>Current Work</h2>
<table><tr><th>Worker</th><th>Work</th><th>Location</th><th>Status</th><th>Start</th></tr>
{% for w in current_works %}
<tr><td>{{w.full_name}}</td><td>{{w.title}}</td><td>{{w.location}}</td>
<td><span class="badge {{w.status|lower}}">{{w.status}}</span></td><td>{{w.start_time or '-'}}</td></tr>
{% else %}<tr><td colspan="5">No work assigned.</td></tr>{% endfor %}
</table>
</div>
"""

WORKER_DASH = """
<h1>Welcome, {{worker.full_name}}</h1>
<div class="grid">
<div class="card"><div class="small">Today's Attendance</div>
<div class="stat">{{ attendance.status if attendance else 'Not Marked' }}</div>
<div class="small">{{ attendance.attendance_date if attendance else today }}</div></div>
<div class="card"><div class="small">Your Active Work</div><div class="stat">{{ active_count }}</div></div>
</div>
<div class="card">
<h2>My Current Work</h2>
{% for w in works %}
<div style="border:1px solid #e2e8f0;border-radius:10px;padding:12px;margin:10px 0">
<b>{{w.title}}</b> — {{w.location}}
<span class="badge {{w.status|lower}}">{{w.status}}</span>
<p>{{w.description or 'No description yet.'}}</p>
{% if w.status=='Running' %}<b>Started:</b> {{w.start_time}}{% endif %}
<a class="btn" href="{{url_for('work_detail',work_id=w.id)}}">Open Work</a>
</div>
{% else %}<p>No work assigned.</p>{% endfor %}
</div>
"""

@app.route("/")
@login_required()
def dashboard():
    user = current_user()
    conn = db()
    if user["role"] == "owner":
        workers = conn.execute(
            "SELECT COUNT(*) c FROM users WHERE role='worker' AND active=1"
        ).fetchone()["c"]
        present = conn.execute(
            """SELECT COUNT(*) c FROM attendance a JOIN users u ON u.id=a.worker_id
               WHERE a.attendance_date=? AND a.status='Present' AND u.active=1""",
            (today(),)
        ).fetchone()["c"]
        running = conn.execute(
            "SELECT COUNT(*) c FROM works WHERE status='Running'"
        ).fetchone()["c"]
        completed = conn.execute(
            "SELECT COUNT(*) c FROM works WHERE status='Completed'"
        ).fetchone()["c"]
        attendance = conn.execute("""
            SELECT u.full_name,u.employee_id,a.status,a.updated_at
            FROM users u LEFT JOIN attendance a
            ON a.worker_id=u.id AND a.attendance_date=?
            WHERE u.role='worker' AND u.active=1 ORDER BY u.full_name
        """,(today(),)).fetchall()
        current_works = conn.execute("""
            SELECT w.*,u.full_name FROM works w JOIN users u ON u.id=w.worker_id
            WHERE w.status IN ('Pending','Running') ORDER BY w.id DESC
        """).fetchall()
        conn.close()
        return page("Owner Dashboard", OWNER_DASH, workers=workers,
                    present=present,running=running,completed=completed,
                    attendance=attendance,current_works=current_works)
    attendance = conn.execute("""
        SELECT * FROM attendance WHERE worker_id=? AND attendance_date=?
    """,(user["id"],today())).fetchone()
    works = conn.execute("""
        SELECT * FROM works WHERE worker_id=? ORDER BY
        CASE status WHEN 'Running' THEN 1 WHEN 'Pending' THEN 2 ELSE 3 END, id DESC
    """,(user["id"],)).fetchall()
    active_count = sum(1 for w in works if w["status"] in ("Pending","Running"))
    conn.close()
    return page("Worker Dashboard", WORKER_DASH, worker=user,
                attendance=attendance,works=works,active_count=active_count,
                today=today())

# ---------------- EMPLOYEES ----------------

EMPLOYEES_HTML = """
<h1>Employees</h1>
<div class="grid">
<div class="card">
<h2>Add Worker</h2>
<form method="post">
<input type="hidden" name="action" value="add">
<label>Full Name</label><input name="full_name" required>
<label>Employee ID</label><input name="employee_id" required>
<label>Username</label><input name="username" required>
<label>Password</label><input name="password" type="password" required>
<button type="submit">Add Worker</button>
</form>
</div>
<div class="card">
<h2>Worker List</h2>
<table><tr><th>Name</th><th>ID</th><th>Username</th><th>Status</th><th>Action</th></tr>
{% for e in employees %}
<tr><td>{{e.full_name}}</td><td>{{e.employee_id}}</td><td>{{e.username}}</td>
<td>{{'Active' if e.active else 'Inactive'}}</td>
<td>
<form class="inline" method="post">
<input type="hidden" name="action" value="toggle">
<input type="hidden" name="id" value="{{e.id}}">
<button class="btn {{'danger' if e.active else 'success'}}" type="submit">
{{'Deactivate' if e.active else 'Activate'}}
</button></form>
</td></tr>
{% endfor %}</table>
</div>
</div>
"""

@app.route("/employees", methods=["GET","POST"])
@login_required("owner")
def employees():
    conn = db()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            try:
                conn.execute("""
                    INSERT INTO users
                    (username,password_hash,full_name,employee_id,role,created_at)
                    VALUES (?,?,?,?,?,?)
                """, (
                    request.form["username"].strip(),
                    generate_password_hash(request.form["password"]),
                    request.form["full_name"].strip(),
                    request.form["employee_id"].strip(),
                    "worker", now_text()
                ))
                conn.commit()
                flash("Worker added successfully.")
            except sqlite3.IntegrityError:
                flash("Username or Employee ID already exists.", "danger")
        elif action == "toggle":
            conn.execute(
                "UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=? AND role='worker'",
                (request.form["id"],)
            )
            conn.commit()
            flash("Worker status updated.")
    employees = conn.execute(
        "SELECT * FROM users WHERE role='worker' ORDER BY full_name"
    ).fetchall()
    conn.close()
    return page("Employees", EMPLOYEES_HTML, employees=employees)

# ---------------- ATTENDANCE ----------------

ATTENDANCE_HTML = """
<h1>Attendance — {{selected_date}} ({{day}})</h1>
<form method="get" class="card">
<label>Select Date</label>
<input type="date" name="date" value="{{selected_date}}">
<button type="submit">Load Date</button>
</form>
<div class="card">
<form method="post">
<input type="hidden" name="attendance_date" value="{{selected_date}}">
<table>
<tr><th>Worker</th><th>Employee ID</th><th>Attendance</th><th>Last Updated</th></tr>
{% for w in workers %}
{% set a=records.get(w.id) %}
<tr>
<td>{{w.full_name}}</td><td>{{w.employee_id}}</td>
<td>
<select name="status_{{w.id}}">
<option value="Present" {{'selected' if a and a.status=='Present'}}>Present</option>
<option value="Absent" {{'selected' if a and a.status=='Absent'}}>Absent</option>
<option value="Leave" {{'selected' if a and a.status=='Leave'}}>Leave</option>
</select>
</td>
<td>{{a.updated_at if a else 'Not updated'}}</td>
</tr>
{% endfor %}
</table>
<br><button class="btn success" type="submit">Save / Update Attendance</button>
</form>
</div>
"""

@app.route("/attendance", methods=["GET","POST"])
@login_required("owner")
def attendance():
    selected_date = request.values.get("date") or request.form.get("attendance_date") or today()
    conn = db()
    workers = conn.execute(
        "SELECT * FROM users WHERE role='worker' AND active=1 ORDER BY full_name"
    ).fetchall()
    if request.method == "POST":
        for w in workers:
            status = request.form.get(f"status_{w['id']}")
            if status in ("Present","Absent","Leave"):
                conn.execute("""
                    INSERT INTO attendance(worker_id,attendance_date,status,updated_at,updated_by)
                    VALUES(?,?,?,?,?)
                    ON CONFLICT(worker_id,attendance_date)
                    DO UPDATE SET status=excluded.status,
                                  updated_at=excluded.updated_at,
                                  updated_by=excluded.updated_by
                """,(w["id"],selected_date,status,now_text(),session["user_id"]))
        conn.commit()
        flash("Attendance saved / updated successfully.")
    rows = conn.execute(
        "SELECT * FROM attendance WHERE attendance_date=?", (selected_date,)
    ).fetchall()
    records = {r["worker_id"]: r for r in rows}
    conn.close()
    return page("Attendance", ATTENDANCE_HTML, workers=workers,
                records=records,selected_date=selected_date,
                day=day_name(selected_date))

MY_ATTENDANCE_HTML = """
<h1>My Attendance</h1>
<div class="card">
<table><tr><th>Date</th><th>Day</th><th>Status</th><th>Updated</th></tr>
{% for a in rows %}
<tr><td>{{a.attendance_date}}</td><td>{{a.day}}</td>
<td><span class="badge {{a.status|lower}}">{{a.status}}</span></td>
<td>{{a.updated_at}}</td></tr>
{% else %}<tr><td colspan="4">No attendance records yet.</td></tr>{% endfor %}
</table>
</div>
"""

@app.route("/my-attendance")
@login_required("worker")
def my_attendance():
    conn = db()
    rows0 = conn.execute(
        "SELECT * FROM attendance WHERE worker_id=? ORDER BY attendance_date DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()
    rows = [dict(r) for r in rows0]
    for r in rows:
        r["day"] = day_name(r["attendance_date"])
    return page("My Attendance", MY_ATTENDANCE_HTML, rows=rows)

# ---------------- WORK ----------------

WORKS_HTML = """
<h1>Work Management</h1>
<div class="grid">
<div class="card">
<h2>Assign Work</h2>
<form method="post">
<input type="hidden" name="action" value="create">
<label>Worker</label>
<select name="worker_id" required>
{% for w in workers %}<option value="{{w.id}}">{{w.full_name}} — {{w.employee_id}}</option>{% endfor %}
</select>
<label>Work Title</label><input name="title" required>
<label>Location</label><input name="location" required>
<label>Description</label><textarea name="description"></textarea>
<button type="submit">Assign Work</button>
</form>
</div>
<div class="card">
<h2>All Work</h2>
<table><tr><th>Worker</th><th>Work</th><th>Location</th><th>Status</th><th>Time</th><th></th></tr>
{% for w in works %}
<tr><td>{{w.full_name}}</td><td>{{w.title}}</td><td>{{w.location}}</td>
<td><span class="badge {{w.status|lower}}">{{w.status}}</span></td>
<td>{{w.start_time or '-'}}</td>
<td><a class="btn" href="{{url_for('work_detail',work_id=w.id)}}">View</a></td></tr>
{% endfor %}</table>
</div>
</div>
"""

@app.route("/works", methods=["GET","POST"])
@login_required("owner")
def works():
    conn = db()
    if request.method == "POST":
        if request.form.get("action") == "create":
            conn.execute("""
                INSERT INTO works
                (worker_id,title,location,description,status,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?)
            """,(
                request.form["worker_id"],request.form["title"].strip(),
                request.form["location"].strip(),request.form.get("description","").strip(),
                "Pending",now_text(),now_text()
            ))
            conn.commit()
            flash("Work assigned successfully.")
    workers = conn.execute(
        "SELECT * FROM users WHERE role='worker' AND active=1 ORDER BY full_name"
    ).fetchall()
    rows = conn.execute("""
        SELECT w.*,u.full_name FROM works w JOIN users u ON u.id=w.worker_id
        ORDER BY w.id DESC
    """).fetchall()
    conn.close()
    return page("Work Management", WORKS_HTML, workers=workers, works=rows)

MY_WORK_HTML = """
<h1>My Work</h1>
{% for w in works %}
<div class="card">
<h2>{{w.title}}</h2>
<p><b>Location:</b> {{w.location}}</p>
<p><b>Status:</b> <span class="badge {{w.status|lower}}">{{w.status}}</span></p>
<p>{{w.description or 'No description.'}}</p>
{% if w.start_time %}<p><b>Started:</b> {{w.start_time}}</p>{% endif %}
<a class="btn" href="{{url_for('work_detail',work_id=w.id)}}">Open / Update</a>
</div>
{% else %}<div class="card">No work assigned yet.</div>{% endfor %}
"""

@app.route("/my-work")
@login_required("worker")
def my_work():
    conn = db()
    works = conn.execute(
        "SELECT * FROM works WHERE worker_id=? ORDER BY id DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()
    return page("My Work", MY_WORK_HTML, works=works)

WORK_DETAIL_HTML = """
<h1>{{work.title}}</h1>
<div class="grid">
<div class="card">
<p><b>Worker:</b> {{work.full_name}}</p>
<p><b>Location:</b> {{work.location}}</p>
<p><b>Status:</b> <span class="badge {{work.status|lower}}">{{work.status}}</span></p>
<p><b>Created:</b> {{work.created_at}}</p>
{% if work.start_time %}<p><b>Started:</b> {{work.start_time}}</p>{% endif %}
{% if work.completed_time %}<p><b>Completed:</b> {{work.completed_time}}</p>{% endif %}
<p>{{work.description or 'No description.'}}</p>

{% if is_worker %}
<h3>Update Work</h3>
<form method="post" enctype="multipart/form-data">
<label>Status</label>
<select name="status">
<option {{'selected' if work.status=='Pending'}}>Pending</option>
<option {{'selected' if work.status=='Running'}}>Running</option>
<option {{'selected' if work.status=='Completed'}}>Completed</option>
</select>
<label>Update / Description</label>
<textarea name="note" placeholder="Write what you did..."></textarea>
<label>Work Photo</label>
<input type="file" name="photo" accept="image/*">
<button class="btn success" type="submit">Save Work Update</button>
</form>
{% endif %}
</div>

<div class="card">
<h2>Work Updates</h2>
{% for u in updates %}
<div style="border-bottom:1px solid #e2e8f0;padding:10px 0">
<div class="small">{{u.created_at}}</div>
<p>{{u.note or ''}}</p>
{% if u.photo %}
<img class="work-photo" src="{{url_for('uploaded_file',filename=u.photo)}}">
{% endif %}
</div>
{% else %}<p>No updates yet.</p>{% endfor %}
</div>
</div>
"""

@app.route("/work/<int:work_id>", methods=["GET","POST"])
@login_required()
def work_detail(work_id):
    user = current_user()
    conn = db()
    work = conn.execute("""
        SELECT w.*,u.full_name FROM works w JOIN users u ON u.id=w.worker_id
        WHERE w.id=?
    """,(work_id,)).fetchone()
    if not work:
        conn.close()
        return "Work not found",404
    if user["role"] == "worker" and work["worker_id"] != user["id"]:
        conn.close()
        return "Access denied",403

    if request.method == "POST":
        if user["role"] != "worker":
            conn.close()
            return "Access denied",403
        status = request.form.get("status")
        if status not in ("Pending","Running","Completed"):
            status = work["status"]
        start_time = work["start_time"]
        completed_time = work["completed_time"]
        if status == "Running" and not start_time:
            start_time = now_text()
        if status == "Completed" and not completed_time:
            completed_time = now_text()
        conn.execute("""
            UPDATE works SET status=?,start_time=?,completed_time=?,updated_at=?
            WHERE id=?
        """,(status,start_time,completed_time,now_text(),work_id))

        photo_name = None
        file = request.files.get("photo")
        if file and file.filename:
            if not allowed_file(file.filename):
                conn.close()
                flash("Only JPG, JPEG, PNG and WEBP images are allowed.","danger")
                return redirect(url_for("work_detail",work_id=work_id))
            ext = secure_filename(file.filename).rsplit(".",1)[1].lower()
            photo_name = f"{work_id}_{int(datetime.now().timestamp())}_{secrets.token_hex(4)}.{ext}"
            file.save(os.path.join(UPLOAD_DIR, photo_name))

        note = request.form.get("note","").strip()
        if note or photo_name:
            conn.execute("""
                INSERT INTO work_updates(work_id,worker_id,note,photo,created_at)
                VALUES(?,?,?,?,?)
            """,(work_id,user["id"],note,photo_name,now_text()))
        conn.commit()
        conn.close()
        flash("Work updated successfully.")
        return redirect(url_for("work_detail",work_id=work_id))

    updates = conn.execute("""
        SELECT * FROM work_updates WHERE work_id=? ORDER BY id DESC
    """,(work_id,)).fetchall()
    conn.close()
    return page("Work Detail", WORK_DETAIL_HTML, work=work, updates=updates,
                is_worker=(user["role"]=="worker"))

@app.route("/uploads/<path:filename>")
@login_required()
def uploaded_file(filename):
    # Access is controlled by login; work-level permission is enforced by UI/routes.
    return send_from_directory(UPLOAD_DIR, filename)

# ---------------- ERROR HANDLERS ----------------

@app.errorhandler(413)
def too_large(_):
    flash("Photo is too large. Maximum size is 10 MB.", "danger")
    return redirect(request.referrer or url_for("dashboard"))

# ---------------- START ----------------

init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "127.0.0.1")
    app.run(host=host, port=port, debug=False)
