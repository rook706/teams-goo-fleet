"""
Teams Goo Fleet Server | سيرفر متابعة النسخ (بموافقة المستخدم)

يستقبل "نبضات" صغيرة من النسخ المسجَّلة ويعرضها في لوحة ويب للأدمن.
لا يخزّن: روابط الاجتماعات، أسماء الحصص، محتوى السجل. العرض فقط، لا تحكم عن بعد.

التثبيت:   pip install fastapi uvicorn python-multipart
التشغيل:
    set TG_ADMIN_PASSWORD=rakansatrook2222@
    set TG_INVITE_CODE=19841977
للنشر: انظر DEPLOY.md (متغيرات: TG_HOST=0.0.0.0  TG_TRUST_PROXY=1  TG_DB=/data/fleet.db)
    python fleet_server.py          (أو: uvicorn fleet_server:app --host 0.0.0.0 --port 8000)

مهم: ضعه خلف HTTPS (Caddy / Nginx / Cloudflare Tunnel) قبل أي استخدام خارج شبكتك.
"""
import collections, hashlib, hmac, html, os, secrets, sqlite3, sys, time
from contextlib import closing
from pathlib import Path

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

HERE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("TG_DB", HERE / "fleet.db"))
ADMIN_PW = os.environ.get("TG_ADMIN_PASSWORD", "")
INVITE = os.environ.get("TG_INVITE_CODE", "")
COOKIE_SECURE = os.environ.get("TG_INSECURE_COOKIE") != "1"   # للتجربة على http فقط: TG_INSECURE_COOKIE=1
ONLINE_SEC = 150          # يعتبر متصلاً إذا آخر نبضة أحدث من هذا
STALE_DAYS = 30           # حذف الأجهزة الصامتة تلقائياً بعد هذه المدة
SESSION_SEC = 8 * 3600

if len(ADMIN_PW) < 8 or len(INVITE) < 6:
    sys.exit("اضبط TG_ADMIN_PASSWORD (8+ أحرف) و TG_INVITE_CODE (6+ أحرف) قبل التشغيل.")


def _secret():
    s = os.environ.get("TG_SECRET")
    if s:
        return s.encode()
    # /app (HERE) ينتمي لـ root والسيرفر يعمل بمستخدم غير مميز: اكتب في /data بدلاً منه
    f = Path(os.environ.get("TG_SECRET_FILE", "/data/.fleet_secret"))
    try:
        if not f.exists():
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(secrets.token_hex(32))
        return f.read_text().strip().encode()
    except OSError:
        # لا صلاحية كتابة أصلاً: سر مؤقت في الذاكرة (يبطل الجلسات المفتوحة عند كل إعادة تشغيل، وهذا متوقع بدون قرص دائم)
        return secrets.token_hex(32).encode()


SECRET = _secret()
app = FastAPI(title="Teams Goo Fleet", docs_url=None, redoc_url=None, openapi_url=None)


# ------------------------------------------------------------------ db
def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with closing(db()) as c, c:
        c.execute("""CREATE TABLE IF NOT EXISTS devices(
            id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT NOT NULL, version TEXT DEFAULT '',
            running INTEGER DEFAULT 0, live INTEGER DEFAULT 0, created REAL NOT NULL, last_seen REAL NOT NULL)""")


init_db()


# ------------------------------------------------------------------ helpers
_hits = collections.defaultdict(collections.deque)


def limited(key, limit, window):
    now, q = time.time(), _hits[key]
    while q and q[0] < now - window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


def client_ip(req: Request):
    return req.client.host if req.client else "?"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def sign(expiry):
    return hmac.new(SECRET, str(expiry).encode(), hashlib.sha256).hexdigest()


def is_admin(req: Request):
    tok = req.cookies.get("tg_admin", "")
    try:
        exp, mac = tok.split(".")
        return int(exp) > time.time() and hmac.compare_digest(mac, sign(exp))
    except ValueError:
        return False


def auth_device(authorization):
    """Authorization: Bearer <device_id>.<secret>"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing key")
    try:
        dev_id, key = authorization[7:].split(".", 1)
    except ValueError:
        raise HTTPException(401, "bad key")
    with closing(db()) as c:
        row = c.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()
    if not row or not hmac.compare_digest(row["key_hash"], sha(key)):
        raise HTTPException(401, "bad key")
    return row


# ------------------------------------------------------------------ device API
class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    version: str = Field(default="", max_length=20)
    invite: str = Field(max_length=64)
    consent: bool


class HeartbeatIn(BaseModel):
    version: str = Field(default="", max_length=20)
    running: bool = False
    live: int = Field(default=0, ge=0, le=50)


@app.post("/api/register")
def register(body: RegisterIn, req: Request):
    if limited(("reg", client_ip(req)), 10, 3600):
        raise HTTPException(429, "too many attempts")
    if not body.consent:
        raise HTTPException(400, "consent required")
    if not hmac.compare_digest(sha(body.invite), sha(INVITE)):
        raise HTTPException(403, "invalid invite code")
    dev_id, key, now = secrets.token_hex(6), secrets.token_urlsafe(32), time.time()
    with closing(db()) as c, c:
        c.execute("INSERT INTO devices(id,name,key_hash,version,created,last_seen) VALUES(?,?,?,?,?,?)",
                  (dev_id, body.name.strip(), sha(key), body.version, now, now))
    return {"device_id": dev_id, "api_key": f"{dev_id}.{key}"}


@app.post("/api/heartbeat")
def heartbeat(body: HeartbeatIn, authorization: str = Header(None)):
    row = auth_device(authorization)
    if limited(("hb", row["id"]), 12, 60):
        raise HTTPException(429, "slow down")
    with closing(db()) as c, c:
        c.execute("UPDATE devices SET version=?, running=?, live=?, last_seen=? WHERE id=?",
                  (body.version, int(body.running), body.live, time.time(), row["id"]))
    return {"ok": True}


@app.delete("/api/device")
def opt_out(authorization: str = Header(None)):
    """المستخدم يوقف المتابعة ويحذف بياناته من السيرفر."""
    row = auth_device(authorization)
    with closing(db()) as c, c:
        c.execute("DELETE FROM devices WHERE id=?", (row["id"],))
    return {"deleted": True}


# ------------------------------------------------------------------ admin web
CSS = """
:root{--bg:#0B1020;--panel:#141B33;--field:#1C2540;--text:#E8E9F5;--muted:#8D93B5;--blue:#5B4BDF;
--green:#2FBF71;--red:#E5484D;--amber:#F5B544;--border:#262F52}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px 'Segoe UI',system-ui,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:28px 20px}
h1{font-size:22px;margin:0 0 2px}.sub{color:var(--muted);margin-bottom:22px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 18px}
.card b{display:block;font-size:11px;color:var(--muted);letter-spacing:.06em}.card span{font-size:24px;font-weight:700}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:10px;overflow:hidden}
th{background:var(--field);color:#DCD8FF;font-size:11px;letter-spacing:.06em;text-align:start;padding:11px 14px}
td{padding:12px 14px;border-top:1px solid var(--border)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-inline-end:8px}
.muted{color:var(--muted)}.scroll{overflow-x:auto}
button{background:#9D2948;color:#fff;border:0;border-radius:6px;padding:6px 12px;cursor:pointer;font-weight:600}
input{background:var(--field);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:10px;width:100%}
.login{max-width:340px;margin:18vh auto;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:28px}
.login button{background:var(--blue);width:100%;margin-top:12px;padding:10px}.err{color:var(--red);margin-top:10px}
"""


def page(body, refresh=False):
    meta = '<meta http-equiv="refresh" content="15">' if refresh else ""
    return HTMLResponse(f'<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">{meta}'
                        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
                        f'<title>Teams Goo · Fleet</title><style>{CSS}</style></head><body>{body}</body></html>',
                        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                                 **({"Strict-Transport-Security": "max-age=31536000"} if COOKIE_SECURE else {}),
                                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"})


def ago(sec):
    sec = int(sec)
    if sec < 60:
        return f"{sec}ث"
    if sec < 3600:
        return f"{sec // 60}د"
    if sec < 86400:
        return f"{sec // 3600}س {sec % 3600 // 60}د"
    return f"{sec // 86400} يوم"


def login_page(err=""):
    return page(f'<form class="login" method="post" action="/admin/login"><h1>🛡 Fleet · الإدارة</h1>'
                f'<p class="sub">أدخل كلمة مرور الأدمن</p><input type="password" name="password" autofocus>'
                f'<button>دخول</button><div class="err">{html.escape(err)}</div></form>')


@app.get("/healthz")
def healthz():
    with closing(db()) as c:
        c.execute("SELECT 1").fetchone()
    return {"ok": True}


@app.get("/")
def root():
    return RedirectResponse("/admin")


@app.get("/admin", response_class=HTMLResponse)
def admin(req: Request):
    if not is_admin(req):
        return login_page()
    now = time.time()
    with closing(db()) as c:
        c.execute("DELETE FROM devices WHERE last_seen < ?", (now - STALE_DAYS * 86400,))
        c.commit()
        rows = c.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
    online = [r for r in rows if now - r["last_seen"] <= ONLINE_SEC]
    running = [r for r in online if r["running"]]
    latest = max((r["version"] for r in rows if r["version"]), default="")
    old = [r for r in rows if r["version"] and r["version"] != latest]
    trs = ""
    for r in rows:
        on = now - r["last_seen"] <= ONLINE_SEC
        col = ("var(--green)" if r["running"] else "var(--amber)") if on else "var(--muted)"
        state = ("يعمل" if r["running"] else "متوقف") if on else "غير متصل"
        trs += (f'<tr><td><span class="dot" style="background:{col}"></span>{html.escape(state)}</td>'
                f'<td>{html.escape(r["name"])}</td><td class="muted">{html.escape(r["version"] or "—")}</td>'
                f'<td>{r["live"] if on else "—"}</td><td class="muted">{ago(now - r["last_seen"])}</td>'
                f'<td class="muted">{html.escape(r["id"])}</td>'
                f'<td><form method="post" action="/admin/delete" onsubmit="return confirm(\'حذف الجهاز؟\')">'
                f'<input type="hidden" name="id" value="{html.escape(r["id"])}"><button>حذف</button></form></td></tr>')
    kp = "".join(f'<div class="card"><b>{t}</b><span>{v}</span></div>' for t, v in (
        ("DEVICES · الأجهزة", len(rows)), ("ONLINE · متصل", len(online)),
        ("RUNNING · الجدولة تعمل", len(running)), ("OUTDATED · إصدار قديم", len(old))))
    body = (f'<div class="wrap"><h1>🛡 Teams Goo · Fleet</h1><div class="sub">النسخ المسجَّلة بموافقة أصحابها · '
            f'عرض فقط · يتحدث كل 15 ثانية</div><div class="kpis">{kp}</div><div class="scroll"><table><tr>'
            f'<th>الحالة</th><th>الجهاز</th><th>الإصدار</th><th>حصص حية</th><th>آخر نبضة</th><th>ID</th><th></th></tr>'
            f'{trs or "<tr><td colspan=7 class=muted>لا توجد أجهزة مسجلة بعد</td></tr>"}</table></div>'
            f'<form method="post" action="/admin/logout" style="margin-top:18px"><button>خروج</button></form></div>')
    return page(body, refresh=True)


@app.post("/admin/login")
def admin_login(req: Request, password: str = Form("")):
    if limited(("login", client_ip(req)), 8, 600):
        return login_page("محاولات كثيرة، انتظر قليلاً")
    if not hmac.compare_digest(sha(password), sha(ADMIN_PW)):
        return login_page("كلمة المرور غير صحيحة")
    exp = int(time.time()) + SESSION_SEC
    r = RedirectResponse("/admin", status_code=303)
    r.set_cookie("tg_admin", f"{exp}.{sign(exp)}", max_age=SESSION_SEC, httponly=True,
                 samesite="strict", secure=COOKIE_SECURE)
    return r


@app.post("/admin/logout")
def admin_logout():
    r = RedirectResponse("/admin", status_code=303)
    r.delete_cookie("tg_admin")
    return r


@app.post("/admin/delete")
def admin_delete(req: Request, id: str = Form("")):
    if not is_admin(req):
        raise HTTPException(401)
    with closing(db()) as c, c:
        c.execute("DELETE FROM devices WHERE id=?", (id,))
    return RedirectResponse("/admin", status_code=303)


if __name__ == "__main__":
    import uvicorn
    behind_proxy = os.environ.get("TG_TRUST_PROXY") == "1"      # فعّله فقط خلف بروكسي HTTPS موثوق
    uvicorn.run(app, host=os.environ.get("TG_HOST", "127.0.0.1"),
                port=int(os.environ.get("PORT") or os.environ.get("TG_PORT") or "8000"),
                proxy_headers=behind_proxy, forwarded_allow_ips="*" if behind_proxy else "127.0.0.1",
                workers=1)
