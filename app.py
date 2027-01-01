"""نظام إدارة التوظيف - Flask + PostgreSQL (Neon).
التشغيل المحلي: pip install -r requirements.txt ثم ضبط DATABASE_URL وSECRET_KEY وADMIN_PASSWORD ثم python app.py
"""
import os
import secrets
import re
from datetime import datetime, date, timedelta, timezone
from io import BytesIO

import psycopg
from psycopg.rows import dict_row
from flask import (
    Flask, request, session, redirect, render_template_string, g,
    abort, flash, send_file
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("يجب ضبط SECRET_KEY في إعدادات الاستضافة")

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("يجب ضبط DATABASE_URL للاتصال بقاعدة Neon")

app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "1") == "1"

ROLES = {
    "admin": "الأدمن",
    "manager": "المدير",
    "supervisor": "مشرف",
    "employee": "موظف",
}
SPEND = {
    "bundle": ("طلب متعدد", 0),
    "report": ("تقرير عادي", 1),
    "super": ("تقرير إشرافي", 2),
    "day": ("يوم حضور", 3),
    "leave": ("يوم إجازة", 4),
    "cash": ("مكافأة مالية", 0),
}
STATES = {"pending": "قيد المراجعة", "ok": "مقبول", "no": "مرفوض"}
CANDIDATE = ["مقبول مبدئيًا", "مرفوض مبدئيًا", "أخرى"]


def now():
    return datetime.now(timezone(timedelta(hours=3)))


def month():
    return now().strftime("%Y-%m")


def db():
    if "db" not in g:
        g.db = psycopg.connect(DATABASE_URL, row_factory=dict_row)
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def q(sql, *args):
    with db().cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchall()


def one(sql, *args):
    with db().cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def run(sql, *args):
    with db().cursor() as cur:
        cur.execute(sql, args)
        count = cur.rowcount
    db().commit()
    return count


def init_db():
    with app.app_context():
        with db().cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    pw TEXT NOT NULL,
                    role TEXT NOT NULL,
                    recorder INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS points (
                    id BIGSERIAL PRIMARY KEY,
                    uid BIGINT NOT NULL REFERENCES users(id),
                    day TEXT NOT NULL,
                    shifts INTEGER NOT NULL,
                    pts INTEGER NOT NULL,
                    "by" TEXT NOT NULL,
                    UNIQUE(uid, day)
                );
                CREATE TABLE IF NOT EXISTS spend (
                    id BIGSERIAL PRIMARY KEY,
                    uid BIGINT NOT NULL REFERENCES users(id),
                    kind TEXT NOT NULL,
                    pts INTEGER NOT NULL,
                    month TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                );
                CREATE TABLE IF NOT EXISTS leaves (
                    id BIGSERIAL PRIMARY KEY,
                    uid BIGINT NOT NULL REFERENCES users(id),
                    start TEXT NOT NULL,
                    "end" TEXT NOT NULL,
                    link TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending'
                );
                CREATE TABLE IF NOT EXISTS hiring (
                    id BIGSERIAL PRIMARY KEY,
                    cand TEXT NOT NULL,
                    discord TEXT NOT NULL,
                    interviewer TEXT NOT NULL,
                    supervisor TEXT NOT NULL,
                    state TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    uid BIGINT NOT NULL REFERENCES users(id),
                    day TEXT NOT NULL,
                    review TEXT NOT NULL DEFAULT 'pending',
                    review_by TEXT,
                    review_day TEXT
                );
                CREATE TABLE IF NOT EXISTS bonus_points (
                    id BIGSERIAL PRIMARY KEY,
                    uid BIGINT NOT NULL REFERENCES users(id),
                    pts INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    "by" TEXT NOT NULL,
                    day TEXT NOT NULL,
                    month TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS deductions (
                    id BIGSERIAL PRIMARY KEY,
                    uid BIGINT NOT NULL REFERENCES users(id),
                    pts INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    "by" TEXT NOT NULL,
                    day TEXT NOT NULL,
                    month TEXT NOT NULL
                );
            """)
            # Safe migrations for databases created by earlier app versions.
            # Existing users tables may predate the recorder permission column.
            cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS recorder INTEGER NOT NULL DEFAULT 0")
            cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS job_title TEXT NOT NULL DEFAULT ''")
            cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS employee_code TEXT NOT NULL DEFAULT ''")
            cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_employee_code_unique ON users(employee_code) WHERE employee_code <> ''")
            cur.execute("ALTER TABLE spend ADD COLUMN IF NOT EXISTS details TEXT NOT NULL DEFAULT ''")
            cur.execute("ALTER TABLE hiring ADD COLUMN IF NOT EXISTS review_reason TEXT NOT NULL DEFAULT ''")
        db().commit()

        # إنشاء حساب الأدمن الأول فقط عند خلو جدول الحسابات.
        if not one("SELECT id FROM users LIMIT 1"):
            admin_name = os.environ.get("ADMIN_USERNAME", "admin").strip()
            admin_password = os.environ.get("ADMIN_PASSWORD")
            if not admin_password or len(admin_password) < 10:
                raise RuntimeError(
                    "قاعدة البيانات جديدة. أضف ADMIN_PASSWORD بطول 10 خانات على الأقل في Render Environment ثم أعد النشر."
                )
            run(
                "INSERT INTO users(name,pw,role) VALUES(%s,%s,'admin')",
                admin_name,
                generate_password_hash(admin_password),
            )


@app.before_request
def guard():
    g.u = None
    if session.get("uid"):
        g.u = one("SELECT * FROM users WHERE id=%s", session["uid"])
        if not g.u:
            session.clear()
    session.setdefault("csrf", secrets.token_hex(24))
    if request.method == "POST":
        if request.form.get("csrf") != session.get("csrf"):
            abort(400)
    if not g.u and request.endpoint not in ("login", "static"):
        return redirect("/login")


def is_admin():
    return bool(g.u and g.u["role"] == "admin")


def is_manager():
    return bool(g.u and g.u["role"] == "manager")


def can_manage():
    return is_admin() or is_manager()


def can_record():
    # الرصد محصور بالأدمن والمدير والمشرف الممنوح صلاحية رصد؛ الموظف لا يرصد مطلقًا.
    return bool(g.u and (can_manage() or (g.u["role"] == "supervisor" and g.u["recorder"])))


def balance(uid):
    got = one(
        "SELECT COALESCE(SUM(pts),0) AS n FROM points WHERE uid=%s AND LEFT(day,7)=%s",
        uid, month()
    )["n"]
    extra = one("SELECT COALESCE(SUM(pts),0) AS n FROM bonus_points WHERE uid=%s AND month=%s", uid, month())["n"]
    got += extra
    used = one(
        "SELECT COALESCE(SUM(pts),0) AS n FROM spend WHERE uid=%s AND month=%s AND status='ok'",
        uid, month()
    )["n"]
    deducted = one(
        "SELECT COALESCE(SUM(pts),0) AS n FROM deductions WHERE uid=%s AND month=%s",
        uid, month()
    )["n"]
    return int(got), int(used + deducted), int(got - used - deducted)


def deduction_total(uid):
    return one(
        "SELECT COALESCE(SUM(pts),0) AS n FROM deductions WHERE uid=%s AND month=%s",
        uid, month()
    )["n"]


PAGE = r"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>بوابة إدارة التوظيف</title>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root{color-scheme:dark;--bg:#071426;--panel:rgba(15,29,47,.88);--line:rgba(218,183,116,.20);--mint:#d9b574;--muted:#b6c1cf;--white:#f7f5ef}
*{box-sizing:border-box}
body{font-family:'IBM Plex Sans Arabic',sans-serif;margin:0;min-height:100vh;color:var(--white);background:radial-gradient(ellipse at 12% 12%,#183858 0,transparent 34%),radial-gradient(ellipse at 92% 88%,#24334b 0,transparent 38%),linear-gradient(135deg,#071426,#10233a 58%,#091523);background-attachment:fixed}
.wrap{max-width:1180px;margin:auto;padding:28px 18px 60px}
nav{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:13px 16px;margin-bottom:24px;border:1px solid var(--line);border-radius:20px;background:var(--panel);backdrop-filter:blur(18px);box-shadow:0 18px 50px #0003}
.brand{font-weight:700;color:var(--mint);margin-left:auto;font-size:1.05rem}
nav a{color:#dce9f5;text-decoration:none;padding:9px 12px;border-radius:11px;font-size:.94rem}
nav a:hover{background:#ffffff12;color:var(--mint)}
.hero{position:relative;overflow:hidden;padding:38px 34px;min-height:220px;border:1px solid var(--line);border-radius:24px;background:radial-gradient(ellipse at 78% 20%,#d9b57424,transparent 32%),linear-gradient(110deg,#0b1728 0%,#142a43 58%,#26364a 100%);margin-bottom:22px;box-shadow:0 22px 60px #0004}.hero:after{content:"✦";position:absolute;left:5%;bottom:-72px;font-size:230px;line-height:1;color:#d9b57412;transform:rotate(-12deg);pointer-events:none}.hero>*{position:relative;z-index:1}
.eyebrow{color:var(--mint);font-size:.85rem;font-weight:700}
h1{font-size:clamp(1.5rem,4vw,2.15rem);margin:7px 0}
h2{font-size:1.2rem;margin:26px 0 13px}
.sub{color:var(--muted);margin:0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:13px;margin:16px 0 24px}
.stat,.panel{border:1px solid var(--line);border-radius:18px;background:var(--panel);backdrop-filter:blur(16px);padding:17px}
.stat small{display:block;color:var(--muted)}
.stat strong{display:block;font-size:1.7rem;margin-top:5px;color:var(--mint)}
form{margin:10px 0;padding:16px;border:1px solid var(--line);border-radius:17px;background:#ffffff08}
input,select,button{font:inherit;padding:11px 13px;margin:5px;border:1px solid var(--line);border-radius:11px;color:var(--white);background:#14283d;max-width:100%}
input::placeholder{color:#91a5b9}
button{background:linear-gradient(135deg,#b68b4d,#e0c184);border:0;font-weight:700;cursor:pointer;transition:.18s}
button:hover{filter:brightness(1.14);transform:translateY(-1px)}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:17px;background:var(--panel);margin:10px 0 22px}
table{width:100%;border-collapse:collapse;min-width:620px}
td,th{padding:13px 12px;border-bottom:1px solid var(--line);text-align:right;vertical-align:middle}
th{color:var(--mint);font-weight:700;background:#ffffff08}
tr:last-child td{border-bottom:0}
td form{display:inline-flex;gap:4px;margin:0;padding:0;border:0;background:none}
td form button{padding:7px 10px;margin:2px}
.msg{padding:12px 15px;border:1px solid #397f70;background:#123b38;border-radius:12px;color:#e3fff7}
.muted{color:var(--muted)}
.login{max-width:510px;margin:8vh auto;padding:20px}
.login .hero{text-align:center;padding:30px}
.login form{padding:22px;background:var(--panel);box-shadow:0 22px 70px #0005}
.login input,.login button{width:calc(100% - 10px);padding:14px;margin:5px}
.login nav{display:none}
.leadership{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin:0 0 22px}
.leader{padding:13px 15px;border:1px solid var(--line);border-radius:15px;background:linear-gradient(135deg,#ffffff10,#ffffff05);text-align:center}
.leader .role{display:block;color:var(--mint);font-size:.82rem;font-weight:700;margin-bottom:4px}
.leader strong{display:block;font-size:1rem}
@media(max-width:650px){.wrap{padding:14px 10px 40px}nav{gap:3px}.brand{width:100%;margin:0 0 5px}nav a{padding:8px;font-size:.88rem}input,select,button{width:100%;margin:5px 0}td form button{width:auto}}

.dashboard-hero{display:flex;align-items:center;justify-content:space-between;gap:24px;min-height:270px}.dashboard-hero .hero-copy{max-width:700px}.dashboard-hero h1{font-size:clamp(2rem,5vw,3.3rem);margin:12px 0;color:#f4e4c5}.dashboard-hero .sub{font-size:1.12rem;max-width:600px}.hero-mark{width:150px;height:150px;flex:0 0 150px;border:1px solid #d9b57488;border-radius:50%;display:grid;place-items:center;color:#e4c58d;font-size:4.5rem;background:radial-gradient(circle,#d9b57420,#07142655);box-shadow:inset 0 0 40px #d9b57412}.quick-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:13px;margin:18px 0 24px}.quick{display:block;text-decoration:none;color:var(--white);padding:18px;border:1px solid var(--line);border-radius:17px;background:linear-gradient(135deg,#ffffff0d,#ffffff04);transition:.2s}.quick:hover{transform:translateY(-3px);border-color:#d9b57488;background:#d9b57410}.quick strong{display:block;color:#e3c58e;font-size:1.05rem;margin-bottom:5px}.quick span{color:var(--muted);font-size:.9rem}.section-head{display:flex;align-items:center;justify-content:space-between;gap:10px}.section-head a{color:#e3c58e;text-decoration:none}.mini-list{padding:0;margin:0;list-style:none}.mini-list li{padding:11px 0;border-bottom:1px solid var(--line);color:var(--muted)}.mini-list li:last-child{border-bottom:0}.mini-list b{color:var(--white)}.gold{color:#e3c58e!important}
@media(max-width:650px){.dashboard-hero{min-height:unset;padding:27px 20px}.hero-mark{display:none}.hero:after{font-size:150px;bottom:-48px}}

</style>
</head>
<body>
<div class="wrap {% if not g.u %}login{% endif %}">
<section class="leadership" aria-label="المسؤولون">
  <div class="leader"><span class="role">مدير</span><strong>معالي مساعد قائد أمن المنشآت – ناصر بن خالد</strong></div>
  <div class="leader"><span class="role">مسؤول</span><strong>سعادة العميد ركن – عبدالله علي</strong></div>
  <div class="leader"><span class="role">نائب مسؤول</span><strong>سعادة العميد – إياد بن سعيد</strong></div>
  <div class="leader"><span class="role">المدير التنفيذي</span><strong>حضرة الرائد – محمد عمران</strong></div>
</section>
{% if g.u %}
<nav><span class="brand">بوابة إدارة التوظيف</span>
<a href="/">الرئيسية</a><a href="/points">النقاط</a><a href="/leaves">الإجازات</a><a href="/hiring">سجل التوظيف</a>
{% if is_admin() %}<a href="/users">إدارة الحسابات</a>{% endif %}
<a href="/logout">خروج · {{g.u.name}}</a></nav>
{% endif %}
{% for m in get_flashed_messages() %}<p class="msg">{{m}}</p>{% endfor %}
"""


def page(body, **kwargs):
    token = '<input type="hidden" name="csrf" value="{{session.csrf}}">'
    # Add CSRF token to every POST form, including forms with onsubmit/classes/other attributes.
    def add_csrf(match):
        opening = match.group(0)
        if re.search(r'name=["\']csrf["\']', opening):
            return opening
        return opening + token
    body = re.sub(r'<form\b(?=[^>]*\bmethod\s*=\s*["\']?post\b)[^>]*>', add_csrf, body, flags=re.I)
    context = {
        "can_manage": can_manage,
        "can_record": can_record,
        "is_admin": is_admin,
    }
    # Merge optional template values safely; callers may also pass is_admin.
    context.update(kwargs)
    return render_template_string(
        PAGE + body + "</div></body></html>", **context
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.u:
        return redirect("/")
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        password = request.form.get("pw", "")
        user = one("SELECT * FROM users WHERE name=%s", name)
        if user and check_password_hash(user["pw"], password):
            session.clear()
            session["uid"] = user["id"]
            return redirect("/")
        flash("اسم المستخدم أو كلمة المرور غير صحيحة")
    return page("""
    <div class="hero"><div class="eyebrow">PRIVATE HR PORTAL</div>
    <h1>مرحبًا بك</h1><p class="sub">سجّل الدخول إلى بوابة إدارة التوظيف</p></div>
    <form method=post><input name=name placeholder="اسم المستخدم" autocomplete="username" required>
    <input name=pw type=password placeholder="كلمة المرور" autocomplete="current-password" required>
    <button>تسجيل الدخول</button></form>
    """)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/")
def home():
    total_users = one("SELECT COUNT(*) AS n FROM users WHERE role IN ('employee','supervisor','manager')")["n"]
    supervisors_count = one("SELECT COUNT(*) AS n FROM users WHERE role='supervisor'")["n"]
    pending_spend = one("SELECT COUNT(*) AS n FROM spend WHERE status='pending'")["n"]
    hiring_count = one("SELECT COUNT(*) AS n FROM hiring WHERE LEFT(day,7)=%s", month())["n"]
    pending_hiring = one("SELECT COUNT(*) AS n FROM hiring WHERE review='pending'")["n"]
    recent = q("SELECT day, cand, review FROM hiring ORDER BY id DESC LIMIT 4")
    return page("""
    <section class="hero dashboard-hero">
      <div class="hero-copy"><div class="eyebrow">بوابة إدارة التوظيف · {{m}}</div>
      <h1>مرحبًا بك، {{g.u.job_title or ROLES.get(g.u.role, g.u.role)}}</h1>
      <p class="sub">الكود الوظيفي: <strong class="gold">{{g.u.employee_code or 'غير محدد'}}</strong></p>
      <p class="sub">منصة موحدة لتنظيم العمل، ومتابعة التوظيف، وتعزيز كفاءة فرق العمل.</p>
      <p class="sub gold" style="margin-top:18px">معًا نبني بيئة عمل آمنة ومهنية</p></div>
      <div class="hero-mark" aria-hidden="true">✦</div>
    </section>
    <div class="grid">
      <div class="stat"><small>طلبات التوظيف هذا الشهر</small><strong>{{hiring_count}}</strong></div>
      <div class="stat"><small>الموظفون والمشرفون</small><strong>{{total_users}}</strong></div>
      <div class="stat"><small>المشرفون</small><strong>{{supervisors_count}}</strong></div>
      <div class="stat"><small>طلبات الصرف المعلقة</small><strong>{{pending_spend}}</strong></div>
    </div>
    <div class="section-head"><h2>الوصول السريع</h2></div>
    <div class="quick-grid">
      <a class="quick" href="/points"><strong>قسم النقاط</strong><span>الأرصدة والرصد والإضافات والخصومات وطلبات الصرف</span></a>
      <a class="quick" href="/hiring"><strong>سجل التوظيف</strong><span>متابعة المقابلات وتقييم الطلبات</span></a>
      <a class="quick" href="/leaves"><strong>الإجازات</strong><span>رفع الطلبات ومتابعة الموافقات</span></a>
      {% if is_admin() %}<a class="quick" href="/users"><strong>إدارة الحسابات</strong><span>إنشاء الحسابات وضبط صلاحيات الرصد</span></a>{% endif %}
    </div>
    <div class="grid">
      <section class="panel"><div class="section-head"><h2>آخر سجلات التوظيف</h2><a href="/hiring">عرض السجل</a></div>
      <ul class="mini-list">{% for r in recent %}<li><b>{{r.cand}}</b> · {{r.day}} · {% if r.review=='pending' %}بانتظار المراجعة{% elif r.review=='yes' %}تم التقييم{% else %}تمت المراجعة{% endif %}</li>{% else %}<li>لا توجد سجلات توظيف حتى الآن.</li>{% endfor %}</ul>
      </section>
      <section class="panel"><div class="section-head"><h2>ملخص المتابعة</h2></div>
      <ul class="mini-list"><li>طلبات توظيف بانتظار المراجعة: <b>{{pending_hiring}}</b></li><li>طلبات صرف بانتظار القرار: <b>{{pending_spend}}</b></li><li>الدور الحالي: <b>{{role}}</b></li></ul>
      </section>
    </div>
    """, m=month(), total_users=total_users, supervisors_count=supervisors_count,
       pending_spend=pending_spend, hiring_count=hiring_count, pending_hiring=pending_hiring,
       recent=recent, role=ROLES.get(g.u["role"], g.u["role"]), ROLES=ROLES)


@app.route("/points", methods=["GET", "POST"])
def points():
    u, f = g.u, request.form
    manager = can_manage()
    recorder = can_record()

    # الموظف يمكنه فتح قسم النقاط فقط لرؤية رسالة تحفيزية؛
    # لا تظهر له أي أدوات رصد أو أرصدة أو طلبات، كما تُرفض أي محاولة POST منه.
    if u["role"] == "employee":
        if request.method == "POST":
            abort(403)
        return page("""
        <section class="hero" style="text-align:center;padding:58px 28px;min-height:300px;display:grid;place-items:center">
          <div>
            <div class="eyebrow">مسارك نحو التميز يبدأ من هنا</div>
            <h1 style="font-size:clamp(1.8rem,5vw,2.8rem)">ودك تشوف وش سالفة النقاط؟ 😉</h1>
            <p class="sub" style="font-size:1.15rem;line-height:2;margin-top:12px">
              شد حيلك واثبت تميزك وترقّى مشرف واستمتع 🔥
            </p>
          </div>
        </section>
        """)

    if request.method == "POST":
        action = f.get("do")
        if action == "deduct" and manager:
            try:
                target = int(f.get("uid", "0"))
                pts = int(f.get("pts", "0"))
            except ValueError:
                target, pts = 0, 0
            reason = f.get("reason", "").strip()
            target_user = one("SELECT id FROM users WHERE id=%s AND role='supervisor'", target)
            if target_user and pts > 0 and reason and pts <= balance(target)[2]:
                run(
                    'INSERT INTO deductions(uid,pts,reason,"by",day,month) VALUES(%s,%s,%s,%s,%s,%s)',
                    target, pts, reason, u["name"], now().date().isoformat(), month()
                )
                flash("تم خصم النقاط وتسجيل السبب")
            else:
                flash("تعذر الخصم؛ تحقق من المشرف والرصيد والسبب")
        elif action == "bonus" and manager:
            try:
                target = int(f.get("uid", "0")); pts = int(f.get("pts", "0"))
                date.fromisoformat(f.get("day", ""))
            except ValueError:
                target, pts = 0, 0
            reason = f.get("reason", "").strip()
            target_user = one("SELECT id FROM users WHERE id=%s AND role='supervisor'", target)
            if target_user and 0 < pts <= 1000 and reason:
                run('INSERT INTO bonus_points(uid,pts,reason,"by",day,month) VALUES(%s,%s,%s,%s,%s,%s)',
                    target, pts, reason, u["name"], f["day"], f["day"][:7])
                flash("تمت إضافة النقاط الإضافية إلى رصيد المشرف")
            else:
                flash("تحقق من المشرف وعدد النقاط والسبب")
        elif action == "add" and recorder:
            shifts = 2 if f.get("shifts") == "2" else 1
            try:
                date.fromisoformat(f.get("day", ""))
                run(
                    "INSERT INTO points(uid,day,shifts,pts,\"by\") SELECT id,%s,%s,%s,%s FROM users WHERE id=%s AND role='supervisor' ON CONFLICT(uid,day) DO NOTHING",
                    f["day"], shifts, 3 if shifts == 2 else 1, u["name"], int(f["uid"])
                )
                flash("تم تسجيل الرصد أو أن اليوم مسجل مسبقًا")
            except (ValueError, KeyError):
                flash("تحقق من بيانات الرصد")
        elif action == "spend" and u["role"] == "supervisor":
            labels = {"report": "تقرير عادي", "super": "تقرير إشرافي", "day": "يوم حضور", "leave": "يوم إجازة"}
            costs = {"report": 1, "super": 2, "day": 3, "leave": 4}
            items, total = [], 0
            try:
                for key, label in labels.items():
                    qty = int(f.get(key + "_qty", "0") or 0)
                    if qty < 0 or qty > 100:
                        raise ValueError
                    if qty:
                        cost = qty * costs[key]; total += cost
                        items.append(f"{label} × {qty}")
                cash_pts = int(f.get("cash_pts", "0") or 0)
                if cash_pts < 0 or cash_pts > 1000:
                    raise ValueError
                if cash_pts:
                    total += cash_pts; items.append(f"مكافأة مالية ({cash_pts} نقطة)")
            except ValueError:
                total, items = 0, []
            if items and 0 < total <= balance(u["id"])[2]:
                run("INSERT INTO spend(uid,kind,pts,month,details) VALUES(%s,'bundle',%s,%s,%s)",
                    u["id"], total, month(), "، ".join(items))
                flash("تم رفع طلب الصرف المجمع")
            else:
                flash("أدخل عنصرًا واحدًا على الأقل وتأكد أن رصيدك يكفي")
        elif action in ("ok", "no") and manager:
            req = one("SELECT * FROM spend WHERE id=%s AND status='pending' AND month=%s", f.get("id", type=int), month())
            if req and (action == "no" or req["pts"] <= balance(req["uid"])[2]):
                run("UPDATE spend SET status=%s WHERE id=%s", action, req["id"])
                flash("تم تحديث حالة الطلب")
            else:
                flash("لا يمكن قبول الطلب؛ تحقق من الرصيد")
        return redirect("/points")

    supervisors = q("SELECT * FROM users WHERE role='supervisor' ORDER BY name")
    shown = supervisors if recorder else ([x for x in supervisors if x["id"] == u["id"]])
    where = "" if manager else " AND s.uid=%s"
    args = (month(),) if manager else (month(), u["id"])
    requests = q(
        "SELECT s.*,u.name FROM spend s JOIN users u ON u.id=s.uid WHERE s.month=%s" +
        where + " ORDER BY s.id DESC", *args
    )
    log_where = "" if recorder else " AND p.uid=%s"
    log_args = (month(),) if recorder else (month(), u["id"])
    logs = q(
        "SELECT p.*,u.name FROM points p JOIN users u ON u.id=p.uid "
        "WHERE LEFT(p.day,7)=%s" + log_where + " ORDER BY p.day DESC", *log_args
    )
    deductions = q(
        'SELECT d.*,u.name FROM deductions d JOIN users u ON u.id=d.uid WHERE d.month=%s ORDER BY d.id DESC',
        month()
    ) if manager else []
    bonuses = q('SELECT b.*,u.name FROM bonus_points b JOIN users u ON u.id=b.uid WHERE b.month=%s ORDER BY b.id DESC', month()) if manager else []
    return page("""
    <div class="hero"><div class="eyebrow">لوحة التحكم · {{m}}</div>
    <h1>أهلًا، {{g.u.name}}</h1><p class="sub">إدارة النقاط والطلبات وسجل العمل من مكان واحد.</p></div>
    {% if g.u.role=='supervisor' %}
    {% set my=balance(g.u.id) %}
    <div class="grid"><div class="stat"><small>النقاط المكتسبة</small><strong>{{my[0]}}</strong></div>
    <div class="stat"><small>المصروف والمخصوم</small><strong>{{my[1]}}</strong></div>
    <div class="stat"><small>الرصيد المتبقي</small><strong>{{my[2]}}</strong></div></div>
    {% endif %}
    {% if recorder %}<h2>رصد الحضور</h2><form method=post><input type=hidden name=do value=add>
    <select name=uid required>{% for s in supervisors %}<option value={{s.id}}>{{s.name}}</option>{% endfor %}</select>
    <input type=date name=day value={{today}} required><select name=shifts><option value=1>فترة · نقطة واحدة</option><option value=2>فترتان · 3 نقاط</option></select><button>تسجيل الرصد</button></form>{% endif %}
    <h2>أرصدة المشرفين</h2><div class=table-wrap><table><tr><th>المشرف</th><th>المكتسبة</th><th>المصروفة والمخصومة</th><th>المتبقي</th></tr>
    {% for s in shown %}{% set b=balance(s.id) %}<tr><td>{{s.name}}</td><td>{{b[0]}}</td><td>{{b[1]}} (خصومات {{deduction_total(s.id)}})</td><td><b>{{b[2]}}</b></td></tr>{% else %}<tr><td colspan=4>لا توجد بيانات للعرض</td></tr>{% endfor %}</table></div>
    {% if manager %}<h2>إضافة نقاط إضافية لمشرف</h2><form method=post><input type=hidden name=do value=bonus>
    <select name=uid required>{% for s in supervisors %}<option value={{s.id}}>{{s.name}}</option>{% endfor %}</select>
    <input type=number name=pts min=1 max=1000 placeholder="عدد النقاط الإضافية" required><input type=date name=day value={{today}} required>
    <input name=reason maxlength=180 placeholder="سبب إضافة النقاط" required><button>إضافة النقاط</button></form>
    <h2>سجل النقاط الإضافية</h2><div class=table-wrap><table><tr><th>المشرف</th><th>النقاط</th><th>السبب</th><th>بواسطة</th><th>التاريخ</th></tr>
    {% for b in bonuses %}<tr><td>{{b.name}}</td><td>{{b.pts}}</td><td>{{b.reason}}</td><td>{{b.by}}</td><td>{{b.day}}</td></tr>{% else %}<tr><td colspan=5>لا توجد إضافات هذا الشهر</td></tr>{% endfor %}</table></div>
    <h2>خصم نقاط من مشرف</h2><form method=post><input type=hidden name=do value=deduct>
    <select name=uid required>{% for s in supervisors %}<option value={{s.id}}>{{s.name}}</option>{% endfor %}</select>
    <input type=number name=pts min=1 placeholder="عدد النقاط" required><input name=reason maxlength=180 placeholder="سبب الخصم" required><button>تأكيد الخصم</button></form>
    <h2>سجل الخصومات</h2><div class=table-wrap><table><tr><th>المشرف</th><th>النقاط</th><th>السبب</th><th>بواسطة</th><th>التاريخ</th></tr>
    {% for d in deductions %}<tr><td>{{d.name}}</td><td>{{d.pts}}</td><td>{{d.reason}}</td><td>{{d.by}}</td><td>{{d.day}}</td></tr>{% else %}<tr><td colspan=5>لا توجد خصومات هذا الشهر</td></tr>{% endfor %}</table></div>{% endif %}
    {% if g.u.role=='supervisor' %}<h2>طلب صرف مجمع</h2><p class=sub>حدد الكميات المطلوبة في طلب واحد، وسيتم حساب مجموع النقاط تلقائيًا عند المراجعة.</p><form method=post><input type=hidden name=do value=spend>
    <label>تقارير عادية (1 نقطة لكل واحد)</label><input type=number min=0 max=100 name=report_qty value=0>
    <label>تقارير إشرافية (2 نقطة لكل واحد)</label><input type=number min=0 max=100 name=super_qty value=0>
    <label>أيام حضور (3 نقاط لكل يوم)</label><input type=number min=0 max=100 name=day_qty value=0>
    <label>أيام إجازة (4 نقاط لكل يوم)</label><input type=number min=0 max=100 name=leave_qty value=0>
    <label>مكافأة مالية (أدخل النقاط المطلوبة)</label><input type=number min=0 max=1000 name=cash_pts value=0><button>رفع الطلب المجمع</button></form>{% endif %}
    <h2>طلبات الصرف</h2><div class=table-wrap><table><tr><th>المشرف</th><th>الطلب</th><th>النقاط</th><th>الحالة</th><th>الإجراء</th></tr>
    {% for r in requests %}<tr><td>{{r.name}}</td><td>{{r.details or SPEND[r.kind][0]}}{% if r.kind=='cash' %} · {{'{:,}'.format(r.pts*100000)}}{% endif %}</td><td>{{r.pts}}</td><td>{{STATES[r.status]}}</td><td>{% if can_manage() and r.status=='pending' %}{% for d,t in [('ok','قبول'),('no','رفض')] %}<form method=post><input type=hidden name=do value={{d}}><input type=hidden name=id value={{r.id}}><button>{{t}}</button></form>{% endfor %}{% else %}—{% endif %}</td></tr>{% else %}<tr><td colspan=5>لا توجد طلبات</td></tr>{% endfor %}</table></div>
    <h2>سجل الرصد</h2><div class=table-wrap><table><tr><th>التاريخ</th><th>المشرف</th><th>النقاط</th><th>بواسطة</th></tr>{% for p in logs %}<tr><td>{{p.day}}</td><td>{{p.name}}</td><td>{{p.pts}}</td><td>{{p.by}}</td></tr>{% else %}<tr><td colspan=4>لا يوجد رصد هذا الشهر</td></tr>{% endfor %}</table></div>
    """, recorder=recorder, supervisors=supervisors, shown=shown, requests=requests,
       logs=logs, deductions=deductions, bonuses=bonuses, balance=balance, deduction_total=deduction_total,
       SPEND=SPEND, STATES=STATES, m=month(), today=now().date())


@app.route("/leaves", methods=["GET", "POST"])
def leaves():
    u, f = g.u, request.form
    manager = can_manage()
    if request.method == "POST":
        if f.get("do") == "add":
            try:
                valid = date.fromisoformat(f["start"]) <= date.fromisoformat(f["end"])
            except (ValueError, KeyError):
                valid = False
            link = f.get("link", "").strip()
            if valid and (not link or link.startswith("https://")):
                run("INSERT INTO leaves(uid,start,\"end\",link) VALUES(%s,%s,%s,%s)",
                    u["id"], f["start"], f["end"], link)
                flash("تم رفع طلب الإجازة")
            else:
                flash("تحقق من التواريخ والرابط")
        elif manager and f.get("do") in ("ok", "no"):
            run("UPDATE leaves SET status=%s WHERE id=%s AND status='pending'",
                f["do"], f.get("id", type=int))
            flash("تم تحديث الطلب")
        return redirect("/leaves")

    today = now().date()
    base = 'SELECT l.*,u.name FROM leaves l JOIN users u ON u.id=l.uid '
    board = q(base + "WHERE l.status='ok' AND l.\"end\">=%s ORDER BY l.start", today.isoformat())
    if manager:
        mine = q(base + "WHERE l.status='pending' ORDER BY l.id DESC")
    else:
        mine = q(base + "WHERE l.uid=%s ORDER BY l.id DESC", u["id"])

    def left(item):
        start = date.fromisoformat(item["start"])
        end = date.fromisoformat(item["end"])
        return f"تبدأ بعد {(start-today).days} يوم" if start > today else f"باقي {(end-today).days+1} يوم"

    return page("""
    <div class=hero><div class=eyebrow>الإجازات</div><h1>طلبات الإجازة</h1><p class=sub>رفع الطلبات ومتابعة الموافقات.</p></div>
    <h2>طلب إجازة جديد</h2><form method=post><input type=hidden name=do value=add>
    من <input type=date name=start required> إلى <input type=date name=end required>
    <input name=link placeholder="رابط ديسكورد (اختياري)"><button>رفع الطلب</button></form>
    <h2>{{'طلبات تنتظر قرارك' if can_manage() else 'طلباتي'}}</h2><div class=table-wrap><table><tr><th>الاسم</th><th>الفترة</th><th>الرابط</th><th>الحالة</th><th>الإجراء</th></tr>
    {% for l in mine %}<tr><td>{{l.name}}</td><td>{{l.start}} إلى {{l.end}}</td><td>{% if l.link %}<a href="{{l.link}}" target=_blank rel=noopener>فتح الرابط</a>{% else %}—{% endif %}</td><td>{{STATES[l.status]}}</td><td>{% if can_manage() and l.status=='pending' %}{% for d,t in [('ok','قبول'),('no','رفض')] %}<form method=post><input type=hidden name=do value={{d}}><input type=hidden name=id value={{l.id}}><button>{{t}}</button></form>{% endfor %}{% else %}—{% endif %}</td></tr>{% else %}<tr><td colspan=5>لا توجد طلبات</td></tr>{% endfor %}</table></div>
    <h2>الإجازات الحالية والقادمة</h2><div class=table-wrap><table><tr><th>الاسم</th><th>البداية</th><th>النهاية</th><th>المدة</th></tr>
    {% for l in board %}<tr><td>{{l.name}}</td><td>{{l.start}}</td><td>{{l.end}}</td><td>{{left(l)}}</td></tr>{% else %}<tr><td colspan=4>لا توجد إجازات معتمدة</td></tr>{% endfor %}</table></div>
    """, mine=mine, board=board, left=left, STATES=STATES)


@app.route("/hiring", methods=["GET", "POST"])
def hiring():
    u, f = g.u, request.form
    manager = can_manage()
    supervisor = u["role"] == "supervisor"
    if request.method == "POST":
        if f.get("do") == "review":
            if not (manager or supervisor):
                abort(403)
            decision = f.get("decision")
            if decision not in ("yes", "no"):
                abort(400)
            review_reason = f.get("review_reason", "").strip()
            if decision == "no" and not review_reason:
                flash("يجب كتابة سبب اختيار خطأ")
                return redirect("/hiring")
            count = run(
                "UPDATE hiring SET review=%s,review_by=%s,review_day=%s,review_reason=%s WHERE id=%s AND review='pending'",
                decision, u["name"], now().date().isoformat(), review_reason, f.get("id", type=int)
            )
            flash("تم تسجيل التقييم" if count else "سبق تقييم هذا الطلب")
            return redirect("/hiring")

        values = [f.get(k, "").strip() for k in
                  ("cand", "discord", "interviewer", "supervisor", "state", "reason")]
        if all(values) and values[1].isdigit() and 17 <= len(values[1]) <= 20 and values[4] in CANDIDATE:
            run(
                "INSERT INTO hiring(cand,discord,interviewer,supervisor,state,reason,uid,day) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
                *values, u["id"], now().date().isoformat()
            )
            flash("تم حفظ سجل المقابلة")
        else:
            flash("عبّئ جميع الخانات وتأكد من معرّف ديسكورد")
        return redirect("/hiring")

    if manager or supervisor:
        rows = q("SELECT h.*,u.name AS employee_name FROM hiring h JOIN users u ON u.id=h.uid ORDER BY h.id DESC")
    else:
        rows = q("SELECT h.*,u.name AS employee_name FROM hiring h JOIN users u ON u.id=h.uid WHERE h.uid=%s ORDER BY h.id DESC", u["id"])

    return page("""
    <div class=hero><div class=eyebrow>سجل التوظيف</div><h1>تسجيل ومراجعة المقابلات</h1><p class=sub>كل طلب يظهر للمشرفين والمدير لمراجعته.</p></div>
    <h2>تسجيل مقابلة جديدة</h2><form method=post><input name=cand placeholder="اسم المتقدم" required>
    <input name=discord placeholder="معرّف ديسكورد" required><input name=interviewer placeholder="موظف المقابلة" required>
    <input name=supervisor placeholder="مشرف التوظيف" required><select name=state>{% for s in C %}<option>{{s}}</option>{% endfor %}</select>
    <input name=reason placeholder="السبب" required><button>حفظ المقابلة</button></form>
    <h2>السجلات</h2><div class=table-wrap><table><tr><th>التاريخ</th><th>رافع الطلب</th><th>المتقدم</th><th>المعرّف</th><th>المقابِل</th><th>المشرف</th><th>الحالة</th><th>السبب</th><th>تقييم المراجعة</th></tr>
    {% for r in rows %}<tr><td>{{r.day}}</td><td>{{r.employee_name}}</td><td>{{r.cand}}</td><td>{{r.discord}}</td><td>{{r.interviewer}}</td><td>{{r.supervisor}}</td><td>{{r.state}}</td><td>{{r.reason}}</td><td>
    {% if r.review=='yes' %}تاكيد{% elif r.review=='no' %}رفض{% else %}بانتظار التقييم{% endif %}
    {% if (supervisor or can_manage()) and r.review=='pending' %}<form method=post><input type=hidden name=do value=review><input type=hidden name=id value={{r.id}}><input name=review_reason placeholder="سبب الرفض (إلزامي عند اختيار خطأ)"><button name=decision value=yes>صح</button><button name=decision value=no>خطأ</button></form>
    {% elif r.review_by %}<small class=muted>بواسطة {{r.review_by}} · {{r.review_day}}{% if r.review=='no' %} · السبب: {{r.review_reason}}{% endif %}</small>{% endif %}</td></tr>
    {% else %}<tr><td colspan=9>لا توجد سجلات</td></tr>{% endfor %}</table></div>
    """, rows=rows, C=CANDIDATE, supervisor=supervisor)


@app.route("/users", methods=["GET", "POST"])
def users():
    if not is_admin():
        abort(403)
    f = request.form
    if request.method == "POST":
        action = f.get("do")
        if action == "add":
            role = f.get("role")
            name = f.get("name", "").strip()
            password = f.get("pw", "")
            job_title = f.get("job_title", "").strip()
            employee_code = f.get("employee_code", "").strip()
            allowed = ("manager", "supervisor", "employee")
            if role in allowed and name and len(password) >= 8 and job_title and employee_code:
                try:
                    run("INSERT INTO users(name,pw,role,job_title,employee_code) VALUES(%s,%s,%s,%s,%s)",
                        name, generate_password_hash(password), role, job_title, employee_code)
                    flash("تم إنشاء الحساب وحفظ المسمى والكود الوظيفي")
                except psycopg.errors.UniqueViolation:
                    db().rollback()
                    flash("اسم المستخدم أو الكود الوظيفي مستخدم من قبل")
            else:
                flash("أكمل جميع البيانات؛ كلمة المرور 8 خانات على الأقل")
        elif action == "toggle":
            user_id = f.get("id", type=int)
            target = one("SELECT * FROM users WHERE id=%s", user_id)
            if target and target["role"] == "supervisor":
                run("UPDATE users SET recorder=CASE WHEN recorder=1 THEN 0 ELSE 1 END WHERE id=%s", user_id)
                flash("تم تحديث صلاحية الرصد")
        elif action == "delete":
            user_id = f.get("id", type=int)
            target = one("SELECT id,role,name FROM users WHERE id=%s", user_id)
            if target and target["role"] in ("manager", "supervisor", "employee"):
                # حذف السجلات التابعة أولاً لتجنب تعارض المفاتيح الأجنبية.
                with db().cursor() as cur:
                    for table in ("points", "spend", "leaves", "hiring", "bonus_points", "deductions"):
                        cur.execute(f"DELETE FROM {table} WHERE uid=%s", (user_id,))
                    cur.execute("DELETE FROM users WHERE id=%s AND role IN ('manager','supervisor','employee')", (user_id,))
                db().commit()
                flash("تم حذف الحساب والسجلات المرتبطة به")
            else:
                flash("لا يمكن حذف حساب الأدمن أو الحساب غير الموجود")
        else:
            flash("تعذر تنفيذ العملية")
        return redirect("/users")

    rows = q("SELECT * FROM users ORDER BY id")
    return page("""
    <div class=hero><div class=eyebrow>إدارة الصلاحيات</div><h1>الحسابات والمستخدمون</h1><p class=sub>الأدمن وحده يستطيع إنشاء الحسابات وحذفها وتحديد مسمياتها وأكوادها الوظيفية.</p></div>
    <h2>إنشاء حساب جديد</h2><form method=post><input type=hidden name=do value=add>
    <input name=name placeholder="اسم المستخدم لتسجيل الدخول" required>
    <input name=job_title placeholder="المسمى الوظيفي بالعربي" required>
    <input name=employee_code placeholder="الكود الوظيفي" required>
    <input name=pw type=password placeholder="كلمة المرور · 8 خانات على الأقل" required>
    <select name=role><option value=manager>مدير</option><option value=supervisor>مشرف</option><option value=employee>موظف</option></select>
    <button>إنشاء الحساب</button></form>
    <h2>الحسابات الحالية</h2><div class=table-wrap><table><tr><th>اسم المستخدم</th><th>المسمى الوظيفي</th><th>الكود الوظيفي</th><th>الصلاحية</th><th>صلاحية الرصد</th><th>إجراء</th></tr>
    {% for x in rows %}<tr><td>{{x.name}}</td><td>{{x.job_title or '—'}}</td><td>{{x.employee_code or '—'}}</td><td>{{ROLES.get(x.role,x.role)}}</td><td>
    {% if x.role == 'supervisor' %}<form method=post><input type=hidden name=do value=toggle><input type=hidden name=id value={{x.id}}><button>{{'سحب صلاحية الرصد' if x.recorder else 'منح صلاحية الرصد'}}</button></form>{% else %}—{% endif %}
    </td><td>{% if x.role in ('manager','supervisor','employee') %}<form method=post onsubmit="return confirm('تأكيد حذف الحساب؟ سيتم حذف سجلاته المرتبطة أيضاً.');"><input type=hidden name=do value=delete><input type=hidden name=id value={{x.id}}><button class=danger>حذف الحساب</button></form>{% else %}حساب محمي{% endif %}</td></tr>
    {% else %}<tr><td colspan=6>لا توجد حسابات</td></tr>{% endfor %}</table></div>
    """, rows=rows, ROLES=ROLES)


@app.errorhandler(403)
def forbidden(_):
    return page('<div class=hero><h1>غير مصرح</h1><p class=sub>ليس لديك صلاحية للوصول إلى هذه الصفحة.</p><a href="/">العودة للرئيسية</a></div>'), 403


@app.errorhandler(404)
def not_found(_):
    return page('<div class=hero><h1>الصفحة غير موجودة</h1><a href="/">العودة للرئيسية</a></div>'), 404


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
