"""موقع إدارة التوظيف. التشغيل: pip install flask ثم python app.py"""
import os, secrets, sqlite3
from datetime import datetime, date, timedelta, timezone
from flask import Flask, request, session, redirect, render_template_string, g, abort, flash
from werkzeug.security import generate_password_hash as hpw, check_password_hash

app = Flask(__name__)

# Production settings: set SECRET_KEY and DATABASE_PATH in the hosting environment.
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key:
    key_file = os.environ.get("SECRET_KEY_FILE", "secret.key")
    if not os.path.exists(key_file):
        with open(key_file, "w", encoding="utf-8") as f:
            f.write(secrets.token_hex(32))
    with open(key_file, encoding="utf-8") as f:
        app.secret_key = f.read().strip()

DATABASE_PATH = os.environ.get("DATABASE_PATH", "hr.db")
os.makedirs(os.path.dirname(DATABASE_PATH) or ".", exist_ok=True)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

ROLES = {"admin": "المدير", "supervisor": "مشرف", "employee": "موظف"}
SPEND = {"report": ("تقرير عادي", 1), "super": ("تقرير إشرافي", 2),
         "day": ("يوم حضور", 3), "leave": ("يوم إجازة", 4), "cash": ("مكافأة مالية", 0)}
STATES = {"pending": "قيد المراجعة", "ok": "مقبول", "no": "مرفوض"}
CANDIDATE = ["مقبول مبدئيًا", "مرفوض مبدئيًا", "أخرى"]

def now(): return datetime.now(timezone(timedelta(hours=3)))  # توقيت السعودية
def month(): return now().strftime("%Y-%m")

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()

def q(sql, *a): return db().execute(sql, a).fetchall()
def run(sql, *a):
    db().execute(sql, a); db().commit()

def init():
    with app.app_context():
        db().executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, pw TEXT, role TEXT, recorder INT DEFAULT 0);
        CREATE TABLE IF NOT EXISTS points(id INTEGER PRIMARY KEY, uid INT, day TEXT, shifts INT, pts INT, by TEXT, UNIQUE(uid,day));
