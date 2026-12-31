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
        CREATE TABLE IF NOT EXISTS spend(id INTEGER PRIMARY KEY, uid INT, kind TEXT, pts INT, month TEXT, status TEXT DEFAULT 'pending');
        CREATE TABLE IF NOT EXISTS leaves(id INTEGER PRIMARY KEY, uid INT, start TEXT, end TEXT, link TEXT, status TEXT DEFAULT 'pending');
        CREATE TABLE IF NOT EXISTS hiring(id INTEGER PRIMARY KEY, cand TEXT, discord TEXT, interviewer TEXT, supervisor TEXT, state TEXT, reason TEXT, uid INT, day TEXT);
        CREATE TABLE IF NOT EXISTS deductions(id INTEGER PRIMARY KEY, uid INT NOT NULL, pts INT NOT NULL, reason TEXT NOT NULL, by TEXT NOT NULL, day TEXT NOT NULL, month TEXT NOT NULL);
        """)
        # Safe, additive migration: keep all existing hiring records.
        cols = {row[1] for row in q("PRAGMA table_info(hiring)")}
        for name, definition in (("review", "TEXT DEFAULT 'pending'"), ("review_by", "TEXT"), ("review_day", "TEXT")):
            if name not in cols:
                db().execute(f"ALTER TABLE hiring ADD COLUMN {name} {definition}")
        db().commit()
        if not q("SELECT 1 FROM users"):
            pw = secrets.token_urlsafe(9)
            run("INSERT INTO users(name,pw,role) VALUES(?,?,?)", "admin", hpw(pw), "admin")
            print(f"\n  حساب المدير: admin   كلمة المرور: {pw}\n")

def balance(uid):  # رصيد الشهر الحالي فقط، فالتصفير الشهري تلقائي
    got = q("SELECT COALESCE(SUM(pts),0) FROM points WHERE uid=? AND substr(day,1,7)=?", uid, month())[0][0]
    used = q("SELECT COALESCE(SUM(pts),0) FROM spend WHERE uid=? AND month=? AND status='ok'", uid, month())[0][0]
    deducted = q("SELECT COALESCE(SUM(pts),0) FROM deductions WHERE uid=? AND month=?", uid, month())[0][0]
    return got, used + deducted, got - used - deducted

def deduction_total(uid):
    return q("SELECT COALESCE(SUM(pts),0) FROM deductions WHERE uid=? AND month=?", uid, month())[0][0]

@app.before_request
def guard():
    g.u = None
    if session.get("uid"):
        r = q("SELECT * FROM users WHERE id=?", session["uid"]); g.u = r[0] if r else None
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]: abort(400)
    if not g.u and request.path != "/login": return redirect("/login")

PAGE = """<!doctype html><html lang=ar dir=rtl><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>إدارة التوظيف</title>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;700&display=swap" rel=stylesheet>
<style>
:root{color-scheme:dark;--panel:rgba(14,25,39,.78);--line:rgba(255,255,255,.13);--accent:#62d6bd;--muted:#a9bacb}
*{box-sizing:border-box}body{font-family:'IBM Plex Sans Arabic',sans-serif;max-width:1120px;min-height:100vh;margin:auto;padding:28px 18px;color:#eef6ff;background:radial-gradient(ellipse at 15% 15%,rgba(26,111,119,.55),transparent 38%),radial-gradient(ellipse at 85% 80%,rgba(57,75,132,.5),transparent 42%),linear-gradient(135deg,#08111f,#101d2d 55%,#0a1723);background-attachment:fixed}
body:before{content:'';position:fixed;inset:0;z-index:-1;backdrop-filter:blur(8px);background:rgba(5,12,22,.22)}
nav{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:14px 16px;margin:0 0 24px;border:1px solid var(--line);border-radius:18px;background:var(--panel);backdrop-filter:blur(18px);box-shadow:0 14px 45px #0003}
a{color:var(--accent);font-weight:700;text-decoration:none}nav a{padding:8px 12px;border-radius:10px}nav a:hover{background:#ffffff12}
h2{font-size:1.25rem;margin:24px 0 14px;color:#fff}form{margin:10px 0;padding:14px;border:1px solid var(--line);border-radius:16px;background:rgba(255,255,255,.045)}
input,select,button{font:inherit;padding:11px 13px;margin:5px;border:1px solid var(--line);border-radius:11px;color:#eef6ff;background:#152538;max-width:100%}input::placeholder{color:#9aabba}button{background:linear-gradient(135deg,#168a79,#176b82);border:0;font-weight:700;cursor:pointer;transition:.2s}button:hover{filter:brightness(1.15);transform:translateY(-1px)}.t{overflow-x:auto;border:1px solid var(--line);border-radius:16px;background:var(--panel);backdrop-filter:blur(16px);margin:10px 0 22px}table{width:100%;border-collapse:collapse;min-width:560px}td,th{padding:13px 12px;border-bottom:1px solid var(--line);text-align:right}th{color:var(--accent);font-weight:700;background:#ffffff08}tr:last-child td{border-bottom:0}td form{display:inline-flex;margin:0;padding:0;border:0;background:none}.m{background:#153e3b;border:1px solid #3c8f7e;color:#e5fff8;padding:12px 16px;border-radius:12px}
body:has(form input[name=pw][type=password]){max-width:520px;display:flex;flex-direction:column;justify-content:center}body:has(form input[name=pw][type=password]) h2{font-size:2rem}body:has(form input[name=pw][type=password]) form{padding:24px;background:var(--panel);backdrop-filter:blur(20px);box-shadow:0 20px 70px #0005}body:has(form input[name=pw][type=password]) input{width:calc(100% - 10px);padding:14px}body:has(form input[name=pw][type=password]) button{width:calc(100% - 10px);padding:14px}
@media(max-width:640px){body{padding:14px 10px}nav{gap:4px}nav a{padding:7px;font-size:.9rem}input,select,button{width:100%;margin:5px 0}td form button{width:auto}}
</style>
{% if g.u %}<nav><a href=/>النقاط</a><a href=/leaves>الإجازات</a><a href=/hiring>سجل التوظيف</a>
{% if g.u.role=='admin' %}<a href=/users>الحسابات</a>{% endif %}<a href=/logout>خروج ({{g.u.name}})</a></nav>{% endif %}
{% for m in get_flashed_messages() %}<p class=m>{{m}}</p>{% endfor %}"""
TOKEN = "<input type=hidden name=csrf value={{session.csrf}}>"

def page(body, **k):
    return render_template_string(PAGE + body.replace("<form method=post>", "<form method=post>" + TOKEN), **k)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("name", "").strip()
        password = request.form.get("pw", "")

        r = q("SELECT * FROM users WHERE name=?", username)
        password_match = bool(r and check_password_hash(r[0]["pw"], password))

        # لا نسجل كلمة المرور أو أي بيانات سرية في السجلات.
        app.logger.info(
            "Login diagnostic: user_found=%s password_match=%s",
            bool(r), password_match
        )

        if password_match:
            session.clear()
            session["uid"] = r[0]["id"]
            return redirect("/")

        flash("الاسم أو كلمة المرور غير صحيحة")

    return page("<h2>تسجيل الدخول</h2><form method=post><input name=name placeholder=الاسم required><input name=pw type=password placeholder='كلمة المرور' required><button>دخول</button></form>")

@app.route("/logout")
def logout():
    session.clear(); return redirect("/login")

@app.route("/", methods=["GET", "POST"])
def home():
    u, f = g.u, request.form
    admin = u["role"] == "admin"; recorder = admin or u["recorder"]
    if request.method == "POST":
        do = f["do"]
        if do == "deduct" and admin:
            try:
                target = int(f.get("uid", "0")); pts = int(f.get("pts", "0")); reason = f.get("reason", "").strip()
            except ValueError:
                target, pts, reason = 0, 0, ""
            target_user = q("SELECT id FROM users WHERE id=? AND role='supervisor'", target)
            if target_user and pts > 0 and reason and pts <= balance(target)[2]:
                run("INSERT INTO deductions(uid,pts,reason,by,day,month) VALUES(?,?,?,?,?,?)", target, pts, reason, u["name"], now().date().isoformat(), month())
                flash("تم خصم النقاط وتسجيل السبب")
            else:
                flash("تعذر الخصم: تحقق من المشرف والرصيد وعدد النقاط والسبب")
        elif do == "add" and recorder:
            shifts = 2 if f["shifts"] == "2" else 1
            try:
                date.fromisoformat(f["day"])
                run("INSERT INTO points(uid,day,shifts,pts,by) SELECT id,?,?,?,? FROM users WHERE id=? AND role='supervisor'",
                    f["day"], shifts, 3 if shifts == 2 else 1, u["name"], f["uid"])
                flash("تم الرصد")
            except sqlite3.IntegrityError: flash("هذا اليوم مرصود لهذا المشرف من قبل")
        elif do == "spend" and u["role"] == "supervisor":
            kind = f["kind"]
            if kind not in SPEND: abort(400)
            pts = SPEND[kind][1] or f.get("pts", 0, type=int)
            if 0 < pts <= balance(u["id"])[2]:
                run("INSERT INTO spend(uid,kind,pts,month) VALUES(?,?,?,?)", u["id"], kind, pts, month()); flash("تم رفع الطلب")
            else: flash("رصيدك لا يكفي")
        elif do in ("ok", "no") and admin:
            r = q("SELECT * FROM spend WHERE id=? AND status='pending' AND month=?", f["id"], month())
            if r and (do == "no" or r[0]["pts"] <= balance(r[0]["uid"])[2]):
                run("UPDATE spend SET status=? WHERE id=?", do, f["id"])
            else: flash("لا يمكن قبول الطلب: الرصيد لا يكفي")
        return redirect("/")
    sups = q("SELECT * FROM users WHERE role='supervisor'")
    shown = sups if recorder else [x for x in sups if x["id"] == u["id"]]
    where, a = ("", []) if admin else (" AND s.uid=?", [u["id"]])
    reqs = q("SELECT s.*,u.name FROM spend s JOIN users u ON u.id=s.uid WHERE month=?" + where + " ORDER BY s.id DESC", month(), *a)
    log = q("SELECT p.*,u.name FROM points p JOIN users u ON u.id=p.uid WHERE substr(day,1,7)=?" + ("" if recorder else " AND p.uid=?") + " ORDER BY day DESC", month(), *([] if recorder else [u["id"]]))
    deduction_rows = q("SELECT d.*,u.name FROM deductions d JOIN users u ON u.id=d.uid WHERE d.month=? ORDER BY d.id DESC", month()) if admin else []
    return page("""{% if recorder %}<h2>رصد الحضور</h2><form method=post><input type=hidden name=do value=add>
<select name=uid required>{% for s in sups %}<option value={{s.id}}>{{s.name}}</option>{% endfor %}</select>
<input type=date name=day value={{today}} required><select name=shifts><option value=1>فترة (نقطة)</option><option value=2>فترتين (3 نقاط)</option></select><button>رصد</button></form>{% endif %}
<h2>أرصدة شهر {{m}}</h2><div class=t><table><tr><th>المشرف<th>المكتسبة<th>المصروفة<th>المتبقي</tr>
{% for s in shown %}{% set b=balance(s.id) %}<tr><td>{{s.name}}<td>{{b[0]}}<td>{{b[1]}} (منها خصم {{deduction_total(s.id)}})<td><b>{{b[2]}}</b></tr>{% endfor %}</table></div>
{% if admin %}<h2>خصم نقاط من مشرف</h2><form method=post><input type=hidden name=do value=deduct><select name=uid required>{% for s in sups %}<option value={{s.id}}>{{s.name}}</option>{% endfor %}</select><input type=number name=pts min=1 placeholder="عدد النقاط" required><input name=reason maxlength=180 placeholder="سبب الخصم" required><button>تأكيد الخصم</button></form>{% endif %}
{% if admin %}<h2>سجل خصومات المدير</h2><div class=t><table><tr><th>المشرف<th>النقاط<th>السبب<th>بواسطة<th>التاريخ</tr>{% for d in deduction_rows %}<tr><td>{{d.name}}<td>{{d.pts}}<td>{{d.reason}}<td>{{d.by}}<td>{{d.day}}</tr>{% else %}<tr><td colspan=5>لا توجد خصومات هذا الشهر</td></tr>{% endfor %}</table></div>{% endif %}
{% if g.u.role=='supervisor' %}<h2>طلب صرف</h2><form method=post><input type=hidden name=do value=spend>
<select name=kind>{% for k,v in SPEND.items() %}<option value={{k}}>{{v[0]}}{% if v[1] %} ({{v[1]}}){% else %} (100,000 للنقطة){% endif %}</option>{% endfor %}</select>
<input type=number min=1 name=pts placeholder="عدد النقاط للمكافأة"><button>رفع الطلب</button></form>{% endif %}
<h2>طلبات الصرف</h2><div class=t><table>{% for r in reqs %}<tr><td>{{r.name}}<td>{{SPEND[r.kind][0]}}{% if r.kind=='cash' %}: {{"{:,}".format(r.pts*100000)}}{% endif %}<td>{{r.pts}} نقطة<td>{{STATES[r.status]}}
<td>{% if g.u.role=='admin' and r.status=='pending' %}{% for d,t in [('ok','قبول'),('no','رفض')] %}<form method=post><input type=hidden name=do value={{d}}><input type=hidden name=id value={{r.id}}><button>{{t}}</button></form>{% endfor %}{% endif %}</tr>{% else %}<tr><td>لا توجد طلبات</tr>{% endfor %}</table></div>
<h2>سجل الرصد</h2><div class=t><table>{% for p in log %}<tr><td>{{p.day}}<td>{{p.name}}<td>{{p.pts}} نقطة<td>رصدها {{p.by}}</tr>{% endfor %}</table></div>""",
        recorder=recorder, sups=sups, shown=shown, reqs=reqs, log=log, deduction_rows=deduction_rows, balance=balance, deduction_total=deduction_total, SPEND=SPEND, STATES=STATES, m=month(), today=now().date())

@app.route("/leaves", methods=["GET", "POST"])
def leaves():
    u, f = g.u, request.form
    admin = u["role"] == "admin"
    if request.method == "POST":
        if f["do"] == "add":
            try: ok = date.fromisoformat(f["start"]) <= date.fromisoformat(f["end"])
            except ValueError: ok = False
            link = f.get("link", "").strip()
            if ok and (not link or link.startswith("https://")):
                run("INSERT INTO leaves(uid,start,end,link) VALUES(?,?,?,?)", u["id"], f["start"], f["end"], link); flash("تم رفع الطلب")
            else: flash("تأكد من التواريخ، والرابط يبدأ بـ https://")
        elif admin and f["do"] in ("ok", "no"):
            run("UPDATE leaves SET status=? WHERE id=? AND status='pending'", f["do"], f["id"])
        return redirect("/leaves")
    today = now().date()
    base = "SELECT l.*,u.name FROM leaves l JOIN users u ON u.id=l.uid "
    board = q(base + "WHERE status='ok' AND end>=? ORDER BY start", today.isoformat())
    mine = q(base + ("WHERE status='pending'" if admin else "WHERE uid=? ORDER BY l.id DESC"), *([] if admin else [u["id"]]))
    def left(l):
        s, e = date.fromisoformat(l["start"]), date.fromisoformat(l["end"])
        return f"تبدأ بعد {(s-today).days} يوم" if s > today else f"باقي {(e-today).days+1} يوم"
    return page("""<h2>طلب إجازة</h2><form method=post><input type=hidden name=do value=add>من <input type=date name=start required> إلى <input type=date name=end required>
<input name=link placeholder="رابط ديسكورد (اختياري)"><button>رفع الطلب</button></form>
<h2>{{'طلبات تنتظر قرارك' if g.u.role=='admin' else 'طلباتي (هنا يظهر القبول أو الرفض)'}}</h2><div class=t><table>
{% for l in mine %}<tr><td>{{l.name}}<td>{{l.start}} إلى {{l.end}}<td>{% if l.link %}<a href="{{l.link}}" target=_blank rel=noopener>الرابط</a>{% endif %}<td>{{STATES[l.status]}}
<td>{% if g.u.role=='admin' %}{% for d,t in [('ok','قبول'),('no','رفض')] %}<form method=post><input type=hidden name=do value={{d}}><input type=hidden name=id value={{l.id}}><button>{{t}}</button></form>{% endfor %}{% endif %}</tr>{% else %}<tr><td>لا توجد طلبات</tr>{% endfor %}</table></div>
<h2>الإجازات الحالية والقادمة</h2><div class=t><table><tr><th>الاسم<th>البداية<th>النهاية<th>المتبقي</tr>
{% for l in board %}<tr><td>{{l.name}}<td>{{l.start}}<td>{{l.end}}<td>{{left(l)}}</tr>{% endfor %}</table></div>""", mine=mine, board=board, left=left, STATES=STATES)

@app.route("/hiring", methods=["GET", "POST"])
def hiring():
    u, f = g.u, request.form
    if request.method == "POST":
        if f.get("do") == "review":
            if u["role"] != "supervisor": abort(403)
            decision = f.get("decision")
            if decision not in ("yes", "no"): abort(400)
            run("UPDATE hiring SET review=?, review_by=?, review_day=? WHERE id=? AND review='pending'", decision, u["name"], now().date().isoformat(), f.get("id", type=int))
            flash("تم تسجيل التقييم" if q("SELECT changes()")[0][0] else "سبق تقييم هذا الطلب")
            return redirect("/hiring")
        v = [f.get(k, "").strip() for k in ("cand", "discord", "interviewer", "supervisor", "state", "reason")]
        if all(v) and v[1].isdigit() and 17 <= len(v[1]) <= 20 and v[4] in CANDIDATE:
            run("INSERT INTO hiring(cand,discord,interviewer,supervisor,state,reason,uid,day) VALUES(?,?,?,?,?,?,?,?)", *v, u["id"], now().date().isoformat()); flash("تم الحفظ")
        else: flash("عبّئ كل الخانات، ومعرّف ديسكورد من 17 إلى 20 رقمًا")
        return redirect("/hiring")
    admin = u["role"] == "admin"
    supervisor = u["role"] == "supervisor"
    rows = q("SELECT h.*,u.name AS employee_name FROM hiring h JOIN users u ON u.id=h.uid" + ("" if (admin or supervisor) else " WHERE h.uid=?") + " ORDER BY h.id DESC", *([] if (admin or supervisor) else [u["id"]]))
    return page("""<h2>تسجيل مقابلة</h2><form method=post><input name=cand placeholder="اسم المتقدم" required><input name=discord placeholder="Copy ID المتقدم" required>
<input name=interviewer placeholder="موظف المقابلة" required><input name=supervisor placeholder="مشرف التوظيف" required>
<select name=state>{% for s in C %}<option>{{s}}</option>{% endfor %}</select><input name=reason placeholder="السبب" required><button>حفظ المقابلة</button></form>
<div class=t><table><tr><th>التاريخ<th>رافع الطلب<th>المتقدم<th>Copy ID<th>المقابِل<th>المشرف<th>الحالة<th>السبب<th>تقييم المشرف</tr>
{% for r in rows %}<tr><td>{{r.day}}<td>{{r.employee_name}}<td>{{r.cand}}<td>{{r.discord}}<td>{{r.interviewer}}<td>{{r.supervisor}}<td>{{r.state}}<td>{{r.reason}}<td>{% if r.review=='yes' %}صح{% elif r.review=='no' %}خطأ{% else %}بانتظار تقييم المشرف{% endif %}{% if supervisor and r.review=='pending' %}<form method=post><input type=hidden name=do value=review><input type=hidden name=id value={{r.id}}><button name=decision value=yes>صح</button><button name=decision value=no>خطأ</button></form>{% elif r.review_by %}<small>بواسطة {{r.review_by}} - {{r.review_day}}</small>{% endif %}</td></tr>{% else %}<tr><td colspan=9>لا توجد طلبات</td></tr>{% endfor %}</table></div>""", rows=rows, C=CANDIDATE, supervisor=supervisor)

@app.route("/users", methods=["GET", "POST"])
def users():
    if g.u["role"] != "admin": abort(403)
    f = request.form
    if request.method == "POST":
        if f["do"] == "add" and f["role"] in ("supervisor", "employee") and len(f["pw"]) >= 6:
            try: run("INSERT INTO users(name,pw,role) VALUES(?,?,?)", f["name"].strip(), hpw(f["pw"]), f["role"])
            except sqlite3.IntegrityError: flash("الاسم مستخدم")
        elif f["do"] == "toggle":
            run("UPDATE users SET recorder=1-recorder WHERE id=?", f["id"])
        else: flash("كلمة المرور 6 خانات على الأقل")
        return redirect("/users")
    return page("""<h2>حساب جديد</h2><form method=post><input type=hidden name=do value=add><input name=name placeholder=الاسم required>
<input name=pw placeholder="كلمة المرور" required><select name=role><option value=supervisor>مشرف</option><option value=employee>موظف</option></select><button>إضافة</button></form>
<div class=t><table>{% for x in rows %}<tr><td>{{x.name}}<td>{{ROLES[x.role]}}<td>{% if x.role!='admin' %}<form method=post><input type=hidden name=do value=toggle><input type=hidden name=id value={{x.id}}>
<button>{{'سحب صلاحية الرصد' if x.recorder else 'إعطاء صلاحية الرصد'}}</button></form>{% endif %}</tr>{% endfor %}</table></div>""", rows=q("SELECT * FROM users"), ROLES=ROLES)

init()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
