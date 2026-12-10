from flask import Flask, request, redirect, url_for, render_template_string, Response, session, flash, send_from_directory, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from datetime import datetime, timedelta, date
from pathlib import Path
import sqlite3, os, csv, io, secrets

BASE = Path(__file__).resolve().parent
DB = BASE / "golf_court.db"
UPLOAD_DIR = BASE / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
ALLOWED = {"png", "jpg", "jpeg", "webp"}

app = Flask(__name__)
secret_file = BASE / ".flask_secret"
if os.environ.get("FLASK_SECRET_KEY"):
    app.secret_key = os.environ["FLASK_SECRET_KEY"]
else:
    if not secret_file.exists():
        secret_file.write_text(secrets.token_hex(32), encoding="utf-8")
    app.secret_key = secret_file.read_text(encoding="utf-8").strip()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)

LOCATIONS = ["Golf Court Grass Area", "Walking Path", "Near Dustbin", "Cafeteria", "Parking Area", "Main Entrance", "Other"]
WASTE_TYPES = ["Plastic", "Paper", "Food / Organic", "Metal / Can", "Glass", "E-waste", "Mixed Waste", "Other"]
DEPARTMENTS = ["CSE", "CTIS", "ECE", "Mechanical", "Civil", "Other"]


def db_conn():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def columns(con, table):
    return {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}


def add_column(con, table, name, definition):
    if name not in columns(con, table):
        con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def init_db():
    con = db_conn()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
      points INTEGER NOT NULL DEFAULT 0, department TEXT DEFAULT 'Other'
    );
    CREATE TABLE IF NOT EXISTS reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, waste TEXT, location TEXT,
      description TEXT, status TEXT DEFAULT 'Pending', date TEXT, photo TEXT,
      anonymous INTEGER DEFAULT 0, department TEXT DEFAULT 'Other'
    );
    CREATE TABLE IF NOT EXISTS cleanup (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, activity TEXT,
      status TEXT DEFAULT 'Pending', date TEXT, department TEXT DEFAULT 'Other'
    );
    CREATE TABLE IF NOT EXISTS points_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, activity TEXT,
      reference_id INTEGER, points INTEGER, UNIQUE(activity, reference_id)
    );
    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, must_change INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS report_votes (
      id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER NOT NULL,
      voter TEXT NOT NULL, vote TEXT NOT NULL, date TEXT,
      UNIQUE(report_id, voter), FOREIGN KEY(report_id) REFERENCES reports(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, location TEXT,
      event_date TEXT, details TEXT, status TEXT DEFAULT 'Open', created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS event_signups (
      id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, username TEXT NOT NULL,
      department TEXT DEFAULT 'Other', status TEXT DEFAULT 'Registered',
      UNIQUE(event_id, username), FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS challenges (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, details TEXT,
      points INTEGER DEFAULT 15, end_date TEXT, status TEXT DEFAULT 'Active'
    );
    CREATE TABLE IF NOT EXISTS challenge_entries (
      id INTEGER PRIMARY KEY AUTOINCREMENT, challenge_id INTEGER NOT NULL, username TEXT NOT NULL,
      proof TEXT, status TEXT DEFAULT 'Pending', created_at TEXT,
      UNIQUE(challenge_id, username), FOREIGN KEY(challenge_id) REFERENCES challenges(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
      message TEXT NOT NULL, created_at TEXT, seen INTEGER DEFAULT 0
    );
    """)
    # Migrate existing project database without deleting existing reports/users.
    for name, definition in [("photo", "TEXT"), ("after_photo", "TEXT"), ("anonymous", "INTEGER DEFAULT 0"), ("department", "TEXT DEFAULT 'Other'")]:
        add_column(con, "reports", name, definition)
    add_column(con, "users", "department", "TEXT DEFAULT 'Other'")
    add_column(con, "cleanup", "department", "TEXT DEFAULT 'Other'")
    if "waste_type" in columns(con, "reports"):
        con.execute("UPDATE reports SET waste=waste_type WHERE waste IS NULL OR waste=''")
    # Preserve legacy point totals if no history exists; otherwise reconcile from the ledger.
    history_count = con.execute("SELECT COUNT(*) FROM points_history").fetchone()[0]
    if history_count:
        con.execute("UPDATE users SET points=COALESCE((SELECT SUM(points) FROM points_history h WHERE h.username=users.username),0)")
    # Create a first admin only once. Change this password immediately after first login.
    admin_name = os.environ.get("ADMIN_USERNAME", "admin")
    admin_pass = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
    if not con.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
        con.execute("INSERT INTO admins(username,password_hash,must_change) VALUES(?,?,1)", (admin_name, generate_password_hash(admin_pass)))
    con.commit()
    con.close()


def now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def register_user(username, department="Other"):
    username = (username or "").strip()[:40]
    if username:
        con = db_conn()
        con.execute("INSERT OR IGNORE INTO users(username,points,department) VALUES(?,0,?)", (username, department or "Other"))
        con.execute("UPDATE users SET department=? WHERE username=? AND (department IS NULL OR department='Other')", (department or "Other", username))
        con.commit(); con.close()
    return username


def award_points(username, activity, ref_id, points):
    if not username:
        return
    con = db_conn()
    cur = con.execute("INSERT OR IGNORE INTO points_history(username,activity,reference_id,points) VALUES(?,?,?,?)", (username, activity, ref_id, points))
    if cur.rowcount:
        con.execute("UPDATE users SET points=COALESCE(points,0)+? WHERE username=?", (points, username))
    con.commit(); con.close()


def notify(username, message):
    if username:
        con = db_conn(); con.execute("INSERT INTO notifications(username,message,created_at) VALUES(?,?,?)", (username, message, now_text())); con.commit(); con.close()


def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin_id"):
            flash("Please log in as administrator first.", "error")
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapped


def save_image(file):
    if not file or not file.filename:
        return None
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED:
        raise ValueError("Please upload a JPG, PNG or WEBP image.")
    name = secrets.token_hex(12) + "." + ext
    file.save(UPLOAD_DIR / name)
    return name


def get_analytics():
    con = db_conn(); rows = con.execute("SELECT * FROM reports").fetchall(); con.close()
    today = date.today(); labels=[]; daily=[]
    for i in range(6, -1, -1):
        d=today-timedelta(days=i); labels.append(d.strftime("%d %b"))
        daily.append(sum(1 for r in rows if (r["date"] or "")[:10] == d.isoformat()))
    categories={}; places={}
    for r in rows:
        categories[r["waste"] or "Other"] = categories.get(r["waste"] or "Other",0)+1
        places[r["location"] or "Other"] = places.get(r["location"] or "Other",0)+1
    cleaned=sum(1 for r in rows if r["status"]=="Cleaned")
    return {"labels":labels,"daily":daily,"categories":sorted(categories.items(),key=lambda x:-x[1]),
            "hotspots":sorted(places.items(),key=lambda x:-x[1]),"total":len(rows),"cleaned":cleaned,
            "pending":len(rows)-cleaned,"rate":round(cleaned*100/len(rows)) if rows else 0}


STYLE = r"""
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
:root{--green:#62edac;--muted:#a6c6b7;--glass:rgba(255,255,255,.075);--border:rgba(255,255,255,.13)}
*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Inter,Arial,sans-serif;color:#f3fff9;background:radial-gradient(ellipse at 10% 10%,rgba(28,180,116,.25),transparent 35%),radial-gradient(ellipse at 90% 80%,rgba(27,112,143,.25),transparent 40%),linear-gradient(135deg,#071b17,#0a2923 50%,#071c24);background-attachment:fixed}
header{padding:20px 6%;display:flex;align-items:center;justify-content:space-between;gap:15px;flex-wrap:wrap;background:rgba(255,255,255,.035);border-bottom:1px solid var(--border);backdrop-filter:blur(20px)}.brand{display:flex;align-items:center;gap:13px}.logo{width:46px;height:46px;display:grid;place-items:center;background:linear-gradient(135deg,#59e8a8,#159e6d);color:#06281b;font-size:25px;border-radius:15px}.brand h1{font-size:18px;margin:0;letter-spacing:1px}.brand p{font-size:11px;color:var(--muted);margin:5px 0 0}.tag{color:var(--green);border:1px solid rgba(85,230,165,.3);background:rgba(85,230,165,.08);padding:9px 13px;border-radius:30px;font-size:11px}
nav{display:flex;gap:6px;flex-wrap:wrap;padding:12px 6%;background:rgba(0,0,0,.12);border-bottom:1px solid var(--border)}nav a{color:#c3dbce;text-decoration:none;font-size:12px;padding:10px 12px;border-radius:10px}nav a:hover,nav a.active{color:var(--green);background:rgba(85,230,165,.12)}main{max-width:1280px;margin:32px auto;padding:0 22px}h2{font-size:25px;margin:0 0 10px}h3{font-size:16px;margin-top:0}.subtitle{color:var(--muted);font-size:13px;line-height:1.7}.glass{background:var(--glass);border:1px solid var(--border);border-radius:18px;backdrop-filter:blur(20px);box-shadow:0 12px 35px rgba(0,0,0,.15)}.hero{padding:30px;margin-bottom:22px;background:linear-gradient(115deg,rgba(53,196,131,.17),rgba(255,255,255,.035))}.hero h2{font-size:clamp(27px,4vw,38px);line-height:1.25}.hero h2 span{color:var(--green)}.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:20px 0}.card,.panel,.feature,.chart{padding:21px}.card h3{font-size:12px;font-weight:500;color:var(--muted);margin:0 0 12px}.number{font-size:30px;font-weight:800;color:var(--green)}.section-title{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin:28px 0 14px}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}.feature p{font-size:12px;color:var(--muted);line-height:1.7}.icon{font-size:24px;margin-bottom:10px}form label{display:block;font-size:12px;color:#c5e1d1;margin:13px 0 7px}input,select,textarea{width:100%;background:rgba(0,0,0,.22);border:1px solid var(--border);color:white;padding:12px;border-radius:10px;outline:none;font:13px Inter,Arial}input:focus,select:focus,textarea:focus{border-color:var(--green)}select option{background:#102b23;color:white}textarea{min-height:90px;resize:vertical}button,.btn{display:inline-block;border:none;cursor:pointer;padding:11px 15px;border-radius:10px;background:linear-gradient(135deg,#5be9aa,#20ad77);color:#06291b;font-size:12px;font-weight:800;text-decoration:none;font-family:inherit}button:hover,.btn:hover{filter:brightness(1.08)}.secondary{background:rgba(255,255,255,.1);color:white;border:1px solid var(--border)}.danger{background:rgba(255,90,90,.15);color:#ffb1b1;border:1px solid rgba(255,90,90,.25)}.small{padding:7px 10px;font-size:10px}.formgrid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.tablewrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:680px}th{color:var(--green);background:rgba(85,230,165,.08);font-size:10px;text-align:left;padding:13px}td{padding:12px;border-bottom:1px solid rgba(255,255,255,.07);font-size:12px;vertical-align:middle}.status{display:inline-block;padding:6px 9px;border-radius:30px;background:rgba(255,190,70,.12);color:#ffca75;font-size:10px}.done{background:rgba(85,230,165,.12);color:var(--green)}.badge{display:inline-block;background:rgba(85,230,165,.12);color:var(--green);border-radius:30px;padding:6px 9px;font-size:10px;margin:3px}.message{padding:12px 14px;border-radius:10px;background:rgba(85,230,165,.1);color:var(--green);margin-bottom:15px;font-size:13px}.error{background:rgba(255,90,90,.12);color:#ffb1b1}.muted{color:var(--muted)}.empty{text-align:center;color:var(--muted);padding:26px}.hotspot{display:flex;justify-content:space-between;padding:11px 0;border-bottom:1px solid var(--border);font-size:12px}.photo{width:92px;height:68px;object-fit:cover;border-radius:9px;border:1px solid var(--border)}.mapgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.maptile{padding:17px;border:1px solid var(--border);border-radius:14px;background:rgba(0,0,0,.14)}.maptile strong{display:block;margin:6px 0}.progress{height:8px;background:rgba(255,255,255,.1);border-radius:20px;overflow:hidden}.progress span{display:block;height:100%;background:var(--green)}.inline{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.inline form{margin:0}footer{text-align:center;padding:25px;color:#78998a;font-size:11px;border-top:1px solid var(--border);margin-top:35px}
@media(max-width:850px){.cards{grid-template-columns:repeat(2,1fr)}.grid3{grid-template-columns:1fr 1fr}.mapgrid{grid-template-columns:1fr 1fr}}@media(max-width:560px){main{padding:0 13px}.hero{padding:21px}.panel,.card,.feature{padding:16px}.formgrid,.grid2,.grid3{grid-template-columns:1fr}.mapgrid{grid-template-columns:1fr}nav{padding:9px}nav a{padding:8px;font-size:11px}}
"""

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }} · Smart Golf Court</title><style>""" + STYLE + r"""</style></head><body>
<header><div class="brand"><div class="logo">🌿</div><div><h1>SMART GOLF COURT</h1><p>Campus Waste & Cleanliness Management</p></div></div><div class="tag">✦ SMART CAMPUS INITIATIVE</div></header>
<nav>
<a href="/" class="{{ 'active' if page=='home' else '' }}">⌂ Dashboard</a><a href="/report" class="{{ 'active' if page=='report' else '' }}">＋ Report</a><a href="/reports" class="{{ 'active' if page=='reports' else '' }}">▤ Reports</a><a href="/campus-map" class="{{ 'active' if page=='map' else '' }}">⌖ Campus Map</a><a href="/cleanup" class="{{ 'active' if page=='cleanup' else '' }}">♻ Cleanup</a><a href="/events" class="{{ 'active' if page=='events' else '' }}">📅 Events</a><a href="/challenges" class="{{ 'active' if page=='challenges' else '' }}">🎯 Challenges</a><a href="/guide" class="{{ 'active' if page=='guide' else '' }}">♻ Bin Guide</a><a href="/bins" class="{{ 'active' if page=='bins' else '' }}">▦ Bin Stations</a><a href="/leaderboard" class="{{ 'active' if page=='leaderboard' else '' }}">🏆 Leaderboard</a><a href="/notifications" class="{{ 'active' if page=='notifications' else '' }}">🔔 Alerts</a><a href="/admin" class="{{ 'active' if page.startswith('admin') else '' }}">🔐 Admin</a>
</nav><main>
{% with msgs=get_flashed_messages(with_categories=true) %}{% for cat,msg in msgs %}<div class="message {{ 'error' if cat=='error' else '' }}">{{ msg }}</div>{% endfor %}{% endwith %}
{% if page=='home' %}
<div class="hero glass"><h2>A cleaner campus begins <span>with you.</span></h2><p class="subtitle">Report waste, verify improvements, join cleanup drives and build a greener campus together.</p><a class="btn" href="/report">＋ Submit a Report</a> <a class="btn secondary" href="/events">Join a Cleanup Drive →</a></div>
<div class="section-title"><div><h2>Campus Overview</h2><p class="subtitle">Live information from submitted reports.</p></div><span class="tag">LIVE DATABASE</span></div>
<div class="cards"><div class="card glass"><h3>📋 Total Reports</h3><div class="number">{{ a.total }}</div></div><div class="card glass"><h3>⏳ Pending</h3><div class="number">{{ a.pending }}</div></div><div class="card glass"><h3>✅ Cleaned</h3><div class="number">{{ a.cleaned }}</div></div><div class="card glass"><h3>🌱 Cleanup Rate</h3><div class="number">{{ a.rate }}%</div></div></div>
<div class="grid2"><div class="panel glass"><h3>📈 Reports in the last 7 days</h3><canvas id="trend" height="210" style="width:100%"></canvas><p class="subtitle">Report volume is not the same as measured physical waste reduction.</p></div><div class="panel glass"><h3>📍 Top litter hotspots</h3>{% for place,count in a.hotspots[:6] %}<div class="hotspot"><span>{{ place }}</span><b>{{ count }} reports</b></div>{% else %}<p class="empty">No reports yet.</p>{% endfor %}</div></div>
<div class="section-title"><div><h2>What you can do</h2><p class="subtitle">More than reporting: take part in campus improvement.</p></div></div><div class="grid3"><div class="feature glass"><div class="icon">📸</div><h3>Photo Evidence</h3><p>Attach a photo to a report and let the admin verify the issue and its resolution.</p></div><div class="feature glass"><div class="icon">🗺️</div><h3>Campus Hotspots</h3><p>Explore a location-wise view of reports and see where attention is needed.</p></div><div class="feature glass"><div class="icon">🏅</div><h3>Eco Challenges</h3><p>Complete weekly sustainability challenges and earn points after approval.</p></div></div>
{% elif page=='report' %}
<div class="panel glass"><h2>🗑️ Submit a Waste Report</h2><p class="subtitle">Reports start as Pending. Only an administrator can change their status.</p><form method="POST" enctype="multipart/form-data"><div class="formgrid"><div><label>Your name (leave blank for anonymous)</label><input name="username" maxlength="40" placeholder="Your name"></div><div><label>Department</label><select name="department">{% for d in departments %}<option>{{ d }}</option>{% endfor %}</select></div><div><label>Waste category</label><select name="waste">{% for w in wastes %}<option>{{ w }}</option>{% endfor %}</select></div><div><label>Location</label><select name="location">{% for l in locations %}<option {{ 'selected' if request.args.get('location')==l else '' }}>{{ l }}</option>{% endfor %}</select></div></div><label>Description</label><textarea name="description" maxlength="500" required placeholder="Describe what you observed..."></textarea><label>Photo evidence (JPG, PNG, WEBP · max 5 MB)</label><input type="file" name="photo" accept="image/png,image/jpeg,image/webp"><p><label><input type="checkbox" name="anonymous" value="yes" style="width:auto"> Submit anonymously (your name will not appear publicly)</label></p><button>Submit Report</button></form></div>
{% elif page=='reports' %}
<div class="section-title"><div><h2>All Waste Reports</h2><p class="subtitle">Public report board. Status changes are restricted to administrators.</p></div><a class="btn" href="/export">↓ Export CSV</a></div><div class="panel glass"><form method="GET" class="inline"><input name="q" value="{{ q }}" placeholder="Search reports" style="flex:1;min-width:170px"><select name="status" style="width:auto"><option value="">All statuses</option><option {{ 'selected' if status=='Pending' else '' }}>Pending</option><option {{ 'selected' if status=='Cleaned' else '' }}>Cleaned</option></select><button>Filter</button></form><div class="tablewrap"><table><tr><th>ID</th><th>REPORTER</th><th>WASTE</th><th>LOCATION</th><th>PHOTO</th><th>STATUS</th><th>COMMUNITY CHECK</th></tr>{% for r in reports %}<tr><td>#{{ r.id }}</td><td>{{ 'Anonymous' if r.anonymous else (r.username or 'Anonymous') }}</td><td>{{ r.waste }}</td><td>{{ r.location }}</td><td>{% if r.photo %}<a href="/uploads/{{ r.photo }}" target="_blank"><img class="photo" src="/uploads/{{ r.photo }}" title="Before photo"></a>{% endif %}{% if r.after_photo %}<a href="/uploads/{{ r.after_photo }}" target="_blank"><img class="photo" src="/uploads/{{ r.after_photo }}" title="After photo"></a>{% endif %}{% if not r.photo and not r.after_photo %}<span class="muted">No photo</span>{% endif %}</td><td><span class="status {{ 'done' if r.status=='Cleaned' else '' }}">{{ r.status }}</span></td><td><div>{{ r.yes_votes }} confirmed · {{ r.no_votes }} flagged</div><form method="POST" action="/vote/{{ r.id }}" class="inline"><input name="voter" placeholder="Your name" required style="width:110px;padding:7px"><button class="small" name="vote" value="Confirm">Confirm</button><button class="small secondary" name="vote" value="Flag">Flag</button></form></td></tr>{% else %}<tr><td colspan="7" class="empty">No reports found.</td></tr>{% endfor %}</table></div></div>
{% elif page=='map' %}
<div class="panel glass"><h2>⌖ Campus Cleanliness Map</h2><p class="subtitle">A schematic location board based on the campus zones available in this project. It is not a GPS-accurate map.</p><div class="mapgrid">{% for p in mapdata %}<div class="maptile"><div class="inline"><span style="font-size:23px">{{ '🔴' if p.pending else '🟢' }}</span><span class="muted">{{ p.total }} reports</span></div><strong>{{ p.location }}</strong><div class="subtitle">{{ p.pending }} pending · {{ p.cleaned }} cleaned</div><div class="progress"><span style="width:{{ p.cleaned_pct }}%"></span></div></div>{% endfor %}</div></div>
{% elif page=='cleanup' %}
<div class="panel glass"><h2>♻ Cleanup Participation</h2><p class="subtitle">Register your participation. Points are awarded only after admin approval.</p><form method="POST"><div class="formgrid"><div><label>Name</label><input name="username" required maxlength="40"></div><div><label>Department</label><select name="department">{% for d in departments %}<option>{{ d }}</option>{% endfor %}</select></div></div><label>Activity</label><select name="activity"><option>Golf Court Cleanup</option><option>Waste Collection</option><option>Plastic Waste Removal</option><option>General Campus Cleaning</option></select><br><br><button>Register Participation</button></form></div><div class="panel glass"><h3>Your participation records</h3><p class="subtitle">Enter your name to view matching records.</p><form method="GET" class="inline"><input name="name" value="{{ name }}" placeholder="Your name"><button>Find</button></form><div class="tablewrap"><table><tr><th>PARTICIPANT</th><th>ACTIVITY</th><th>STATUS</th><th>DATE</th></tr>{% for c in cleanup %}<tr><td>{{ c.username }}</td><td>{{ c.activity }}</td><td><span class="status {{ 'done' if c.status=='Approved' else '' }}">{{ c.status }}</span></td><td>{{ c.date }}</td></tr>{% else %}<tr><td colspan="4" class="empty">No matching records.</td></tr>{% endfor %}</table></div></div>
{% elif page=='events' %}
<div class="section-title"><div><h2>📅 Cleanup Drives & Events</h2><p class="subtitle">Join a campus event and participate with other students.</p></div></div><div class="grid3">{% for e in events %}<div class="feature glass"><span class="badge">{{ e.status }}</span><h3>{{ e.title }}</h3><p>📍 {{ e.location or 'Campus' }}<br>🗓 {{ e.event_date or 'Date to be announced' }}</p><p>{{ e.details }}</p><form method="POST" action="/join-event/{{ e.id }}"><label>Your name</label><input name="username" required maxlength="40"><label>Department</label><select name="department">{% for d in departments %}<option>{{ d }}</option>{% endfor %}</select><br><br><button {% if e.status!='Open' %}disabled{% endif %}>Join Event</button></form></div>{% else %}<div class="panel glass empty">No events announced yet.</div>{% endfor %}</div>
{% elif page=='challenges' %}
<div class="section-title"><div><h2>🎯 Eco Challenges</h2><p class="subtitle">Take on a challenge. Admin approval is required before points are awarded.</p></div></div><div class="grid3">{% for c in challenges %}<div class="feature glass"><span class="badge">{{ c.status }}</span><h3>{{ c.title }}</h3><p>{{ c.details }}</p><p><b class="number" style="font-size:20px">+{{ c.points }} pts</b> · Ends {{ c.end_date or 'No deadline' }}</p><form method="POST" action="/challenge/{{ c.id }}"><label>Your name</label><input name="username" required maxlength="40"><label>Short completion note / proof</label><textarea name="proof" required maxlength="300"></textarea><button {% if c.status!='Active' %}disabled{% endif %}>Submit completion</button></form></div>{% else %}<div class="panel glass empty">No active challenges yet.</div>{% endfor %}</div>
{% elif page=='bins' %}
<div class="panel glass"><h2>▦ Campus Bin Stations</h2><p class="subtitle">Each station has a short station code. A printed QR can point to that station's report link; for this local demo, select a station below to open a pre-filled report form.</p><div class="mapgrid">{% for b in bins %}<div class="maptile"><div class="icon">{{ b.icon }}</div><strong>{{ b.name }}</strong><p class="subtitle">Station code: {{ b.code }}</p><a class="btn small" href="/report?location={{ b.location|urlencode }}">Report bin issue</a></div>{% endfor %}</div><p class="subtitle">To use physical QR stickers, generate a QR code for each station URL using any QR-code generator and print the station code below it.</p></div>
{% elif page=='guide' %}
<div class="panel glass"><h2>♻ Waste Segregation Guide</h2><p class="subtitle">A quick guide to choosing the right waste stream. Follow the bins and rules provided by your campus.</p><div class="grid3">{% for item in guide %}<div class="feature glass"><div class="icon">{{ item.icon }}</div><h3>{{ item.name }}</h3><p>{{ item.examples }}</p><span class="badge">{{ item.bin }}</span></div>{% endfor %}</div><p class="subtitle">If an item is contaminated, hazardous or uncertain, do not mix it with ordinary recyclables. Ask campus housekeeping for the correct disposal route.</p></div>
{% elif page=='leaderboard' %}
<div class="hero glass"><h2>🏆 Clean Campus <span>Champions</span></h2><p class="subtitle">Points are awarded for reports and admin-approved participation.</p></div><div class="panel glass"><div class="tablewrap"><table><tr><th>RANK</th><th>PARTICIPANT</th><th>DEPARTMENT</th><th>POINTS</th><th>BADGES</th></tr>{% for u in leaderboard %}<tr><td>{{ ['🥇','🥈','🥉'][loop.index0] if loop.index<=3 else loop.index }}</td><td>{{ u.username }}</td><td>{{ u.department }}</td><td><b style="color:var(--green)">{{ u.points }} pts</b></td><td>{% if u.points>=100 %}<span class="badge">Eco Legend</span>{% endif %}{% if u.reports>=1 %}<span class="badge">First Report</span>{% endif %}{% if u.cleanups>=1 %}<span class="badge">Cleanup Hero</span>{% endif %}</td></tr>{% else %}<tr><td colspan="5" class="empty">No participants yet.</td></tr>{% endfor %}</table></div></div><div class="panel glass"><h3>Department leaderboard</h3>{% for d in departments_rank %}<div class="hotspot"><span>{{ d.department }}</span><b>{{ d.points }} pts · {{ d.members }} participants</b></div>{% else %}<p class="empty">No department data yet.</p>{% endfor %}</div>
{% elif page=='notifications' %}
<div class="panel glass"><h2>🔔 Report Notifications</h2><p class="subtitle">Look up updates using the name entered when you submitted a report.</p><form method="GET" class="inline"><input name="name" value="{{ name }}" placeholder="Your username" required><button>View alerts</button></form>{% for n in notifications %}<div class="hotspot"><span>{{ n.message }}</span><small class="muted">{{ n.created_at }}</small></div>{% else %}<p class="empty">Enter your name to view notifications.</p>{% endfor %}</div>
{% elif page=='admin_login' %}
<div class="panel glass" style="max-width:480px;margin:40px auto"><h2>🔐 Administrator Login</h2><p class="subtitle">This area is restricted. Student pages cannot change report or approval statuses.</p><form method="POST"><label>Admin username</label><input name="username" required autocomplete="username"><label>Password</label><input name="password" type="password" required autocomplete="current-password"><br><br><button>Secure Login</button></form></div>
{% elif page=='admin' %}
<div class="section-title"><div><h2>🔐 Administrator Control Panel</h2><p class="subtitle">Signed in as {{ admin_name }}. Only this protected area can update statuses.</p></div><a class="btn secondary" href="/admin/logout">Log out</a></div>
{% if must_change %}<div class="message error">Your initial password is still active. Change it before managing the system.</div>{% endif %}
<div class="cards"><div class="card glass"><h3>Total reports</h3><div class="number">{{ a.total }}</div></div><div class="card glass"><h3>Pending reports</h3><div class="number">{{ a.pending }}</div></div><div class="card glass"><h3>Cleaned reports</h3><div class="number">{{ a.cleaned }}</div></div><div class="card glass"><h3>Cleanup rate</h3><div class="number">{{ a.rate }}%</div></div></div>
<div class="panel glass"><h3>Manage report status</h3><p class="subtitle">Set a report to Pending or Cleaned. This is the only place where report status can be changed.</p><div class="tablewrap"><table><tr><th>ID</th><th>REPORTER</th><th>WASTE / LOCATION</th><th>PHOTO</th><th>CURRENT STATUS</th><th>ADMIN ACTION</th></tr>{% for r in reports %}<tr><td>#{{ r.id }}</td><td>{{ 'Anonymous' if r.anonymous else r.username }}</td><td>{{ r.waste }}<br><span class="muted">{{ r.location }}</span></td><td>{% if r.photo %}<a href="/uploads/{{ r.photo }}" target="_blank"><img class="photo" src="/uploads/{{ r.photo }}" title="Before photo"></a>{% endif %}{% if r.after_photo %}<a href="/uploads/{{ r.after_photo }}" target="_blank"><img class="photo" src="/uploads/{{ r.after_photo }}" title="After photo"></a>{% endif %}{% if not r.photo and not r.after_photo %}—{% endif %}</td><td><span class="status {{ 'done' if r.status=='Cleaned' else '' }}">{{ r.status }}</span></td><td><form method="POST" enctype="multipart/form-data" action="/admin/report/{{ r.id }}/status" class="inline"><select name="status" style="width:auto"><option {{ 'selected' if r.status=='Pending' else '' }}>Pending</option><option {{ 'selected' if r.status=='Cleaned' else '' }}>Cleaned</option></select><input type="file" name="after_photo" accept="image/png,image/jpeg,image/webp" style="max-width:145px;padding:6px" title="Optional after-cleanup photo"><button class="small">Save</button></form></td></tr>{% else %}<tr><td colspan="6" class="empty">No reports.</td></tr>{% endfor %}</table></div></div>
<div class="panel glass"><h3>Event registrations</h3><div class="tablewrap"><table><tr><th>EVENT</th><th>STUDENT</th><th>DEPARTMENT</th><th>REGISTERED</th></tr>{% for s in signups %}<tr><td>{{ s.title }}</td><td>{{ s.username }}</td><td>{{ s.department }}</td><td>{{ s.status }}</td></tr>{% else %}<tr><td colspan="4" class="empty">No event registrations yet.</td></tr>{% endfor %}</table></div></div>
<div class="grid2"><div class="panel glass"><h3>Cleanup approvals</h3><div class="tablewrap"><table><tr><th>USER</th><th>ACTIVITY</th><th>STATUS</th><th>ACTION</th></tr>{% for c in cleanup %}<tr><td>{{ c.username }}</td><td>{{ c.activity }}</td><td>{{ c.status }}</td><td>{% if c.status=='Pending' %}<form method="POST" action="/admin/cleanup/{{ c.id }}"><button class="small">Approve +20</button></form>{% else %}Approved{% endif %}</td></tr>{% else %}<tr><td colspan="4" class="empty">No cleanup requests.</td></tr>{% endfor %}</table></div></div>
<div class="panel glass"><h3>Challenge completion approvals</h3><div class="tablewrap"><table><tr><th>CHALLENGE</th><th>USER</th><th>PROOF</th><th>ACTION</th></tr>{% for c in entries %}<tr><td>{{ c.title }}</td><td>{{ c.username }}</td><td>{{ c.proof }}</td><td>{% if c.status=='Pending' %}<form method="POST" action="/admin/challenge-entry/{{ c.id }}"><button class="small">Approve</button></form>{% else %}Approved{% endif %}</td></tr>{% else %}<tr><td colspan="4" class="empty">No pending challenge submissions.</td></tr>{% endfor %}</table></div></div></div>
<div class="grid2"><div class="panel glass"><h3>＋ Create cleanup event</h3><form method="POST" action="/admin/event"><label>Event title</label><input name="title" required><label>Location</label><input name="location"><label>Date</label><input type="date" name="event_date"><label>Details</label><textarea name="details"></textarea><br><br><button>Create event</button></form><h3 style="margin-top:24px">Existing events</h3>{% for e in events %}<div class="hotspot"><span>{{ e.title }} · {{ e.status }}</span><form method="POST" action="/admin/event/{{ e.id }}/toggle"><button class="small secondary">{{ 'Close' if e.status=='Open' else 'Reopen' }}</button></form></div>{% endfor %}</div>
<div class="panel glass"><h3>＋ Create eco challenge</h3><form method="POST" action="/admin/challenge"><label>Challenge title</label><input name="title" required><label>Details</label><textarea name="details"></textarea><div class="formgrid"><div><label>Reward points</label><input type="number" name="points" min="1" max="500" value="15"></div><div><label>End date</label><input type="date" name="end_date"></div></div><br><button>Create challenge</button></form><h3 style="margin-top:24px">Password & security</h3><form method="POST" action="/admin/password"><label>Current password</label><input type="password" name="current" required><label>New password (minimum 10 characters)</label><input type="password" name="new" minlength="10" required><label>Confirm new password</label><input type="password" name="confirm" minlength="10" required><br><br><button>Change admin password</button></form></div></div>
{% endif %}
</main><footer>SMART GOLF COURT · IPS MINI PROJECT · BUILD A CLEANER CAMPUS 🌱</footer>
<script>
const labels={{ chart_labels|default([])|tojson }};const values={{ chart_values|default([])|tojson }};const cv=document.getElementById('trend');if(cv){const ctx=cv.getContext('2d');const w=cv.clientWidth||500,h=210,dpr=window.devicePixelRatio||1;cv.width=w*dpr;cv.height=h*dpr;ctx.scale(dpr,dpr);const max=Math.max(4,...values)+1;ctx.strokeStyle='rgba(255,255,255,.14)';ctx.fillStyle='#a6c6b7';ctx.font='10px Arial';for(let i=0;i<5;i++){let y=15+i*40;ctx.beginPath();ctx.moveTo(30,y);ctx.lineTo(w-8,y);ctx.stroke()}ctx.beginPath();values.forEach((v,i)=>{let x=35+i*(w-50)/Math.max(1,values.length-1),y=175-v/max*150;i?ctx.lineTo(x,y):ctx.moveTo(x,y)});ctx.strokeStyle='#62edac';ctx.lineWidth=3;ctx.stroke();labels.forEach((t,i)=>{let x=35+i*(w-50)/Math.max(1,labels.length-1);ctx.fillStyle='#a6c6b7';ctx.textAlign='center';ctx.fillText(t,x,198)})}
</script></body></html>"""


def render(page, title, **kwargs):
    kwargs.setdefault("chart_labels", [])
    kwargs.setdefault("chart_values", [])
    return render_template_string(PAGE, page=page, title=title, **kwargs)


@app.route("/")
def home():
    a=get_analytics(); con=db_conn(); con.close()
    return render("home","Dashboard",a=a,chart_labels=a["labels"],chart_values=a["daily"])


@app.route("/report", methods=["GET","POST"])
def report():
    if request.method=="POST":
        username=(request.form.get("username") or "").strip()[:40]
        anonymous=1 if request.form.get("anonymous")=="yes" or not username else 0
        department=request.form.get("department","Other")
        waste=request.form.get("waste","Other"); location=request.form.get("location","Other")
        description=(request.form.get("description") or "").strip()
        if not description:
            flash("Please add a description.","error"); return redirect(url_for("report"))
        try: photo=save_image(request.files.get("photo"))
        except ValueError as e: flash(str(e),"error"); return redirect(url_for("report"))
        if username: register_user(username,department)
        con=db_conn()
        report_cols = columns(con, "reports")
        if "waste_type" in report_cols:
            cur=con.execute("INSERT INTO reports(username,waste,waste_type,location,description,status,date,photo,anonymous,department) VALUES(?,?,?,?,?,?,?,?,?,?)",(username or "Anonymous",waste,waste,location,description,"Pending",now_text(),photo,anonymous,department))
        else:
            cur=con.execute("INSERT INTO reports(username,waste,location,description,status,date,photo,anonymous,department) VALUES(?,?,?,?,?,?,?,?,?)",(username or "Anonymous",waste,location,description,"Pending",now_text(),photo,anonymous,department))
        rid=cur.lastrowid; con.commit(); con.close()
        if username and not anonymous: award_points(username,"report",rid,10); notify(username,f"Your report #{rid} was received and is Pending review.")
        flash("Report submitted. Its status can only be changed by an administrator.")
        return redirect(url_for("reports"))
    return render("report","Submit Report",departments=DEPARTMENTS,wastes=WASTE_TYPES,locations=LOCATIONS)


@app.route("/reports")
def reports():
    q=request.args.get("q","").strip(); status=request.args.get("status","")
    con=db_conn(); sql="SELECT r.*, (SELECT COUNT(*) FROM report_votes v WHERE v.report_id=r.id AND v.vote='Confirm') yes_votes,(SELECT COUNT(*) FROM report_votes v WHERE v.report_id=r.id AND v.vote='Flag') no_votes FROM reports r WHERE 1=1"; params=[]
    if q: sql+=" AND (r.username LIKE ? OR r.waste LIKE ? OR r.location LIKE ? OR r.description LIKE ?)"; params += [f"%{q}%"]*4
    if status in ("Pending","Cleaned"): sql+=" AND r.status=?"; params.append(status)
    sql+=" ORDER BY r.id DESC"; rows=con.execute(sql,params).fetchall(); con.close()
    return render("reports","Reports",reports=rows,q=q,status=status)


@app.route("/vote/<int:rid>",methods=["POST"])
def vote(rid):
    voter=(request.form.get("voter") or "").strip()[:40]; vote=request.form.get("vote")
    if not voter or vote not in ("Confirm","Flag"): flash("Enter your name and choose a valid vote.","error")
    else:
        con=db_conn(); exists=con.execute("SELECT id FROM reports WHERE id=?",(rid,)).fetchone()
        if exists:
            con.execute("INSERT INTO report_votes(report_id,voter,vote,date) VALUES(?,?,?,?) ON CONFLICT(report_id,voter) DO UPDATE SET vote=excluded.vote,date=excluded.date",(rid,voter,vote,now_text())); con.commit(); flash("Your community feedback was recorded.")
        else: flash("Report not found.","error")
        con.close()
    return redirect(url_for("reports"))


@app.route("/campus-map")
def campus_map():
    con=db_conn(); rows=con.execute("SELECT location,COUNT(*) total,SUM(CASE WHEN status='Pending' THEN 1 ELSE 0 END) pending,SUM(CASE WHEN status='Cleaned' THEN 1 ELSE 0 END) cleaned FROM reports GROUP BY location ORDER BY total DESC").fetchall(); con.close()
    by={r["location"]:r for r in rows}; data=[]
    for loc in LOCATIONS:
        r=by.get(loc); total=r["total"] if r else 0; cleaned=r["cleaned"] if r else 0
        data.append({"location":loc,"total":total,"pending":r["pending"] if r else 0,"cleaned":cleaned,"cleaned_pct":round(cleaned*100/total) if total else 0})
    return render("map","Campus Map",mapdata=data)


@app.route("/cleanup",methods=["GET","POST"])
def cleanup():
    if request.method=="POST":
        name=(request.form.get("username") or "").strip()[:40]; activity=request.form.get("activity","Cleanup"); dept=request.form.get("department","Other")
        if not name: flash("Enter your name.","error")
        else:
            register_user(name,dept); con=db_conn(); con.execute("INSERT INTO cleanup(username,activity,status,date,department) VALUES(?,?,?,?,?)",(name,activity,"Pending",now_text(),dept)); con.commit(); con.close(); flash("Participation submitted. Awaiting admin approval.")
        return redirect(url_for("cleanup",name=name))
    name=request.args.get("name","").strip(); con=db_conn(); rows=con.execute("SELECT * FROM cleanup WHERE username LIKE ? ORDER BY id DESC",(f"%{name}%" if name else "__no_match__",)).fetchall(); con.close()
    return render("cleanup","Cleanup Participation",cleanup=rows,name=name,departments=DEPARTMENTS)


@app.route("/events")
def events():
    con=db_conn(); rows=con.execute("SELECT * FROM events ORDER BY event_date IS NULL,event_date").fetchall(); con.close()
    return render("events","Cleanup Events",events=rows,departments=DEPARTMENTS)


@app.route("/join-event/<int:eid>",methods=["POST"])
def join_event(eid):
    name=(request.form.get("username") or "").strip()[:40]; dept=request.form.get("department","Other")
    if not name: flash("Enter your name.","error")
    else:
        register_user(name,dept); con=db_conn(); event=con.execute("SELECT status FROM events WHERE id=?",(eid,)).fetchone()
        if event and event["status"]=="Open":
            con.execute("INSERT OR IGNORE INTO event_signups(event_id,username,department) VALUES(?,?,?)",(eid,name,dept)); con.commit(); flash("You are registered for the event.")
        else: flash("This event is closed or unavailable.","error")
        con.close()
    return redirect(url_for("events"))


@app.route("/challenges")
def challenges():
    con=db_conn(); rows=con.execute("SELECT * FROM challenges ORDER BY id DESC").fetchall(); con.close()
    return render("challenges","Eco Challenges",challenges=rows)


@app.route("/challenge/<int:cid>",methods=["POST"])
def submit_challenge(cid):
    name=(request.form.get("username") or "").strip()[:40]; proof=(request.form.get("proof") or "").strip()[:300]
    if not name or not proof: flash("Enter your name and completion note.","error")
    else:
        register_user(name); con=db_conn(); c=con.execute("SELECT status FROM challenges WHERE id=?",(cid,)).fetchone()
        if c and c["status"]=="Active": con.execute("INSERT OR IGNORE INTO challenge_entries(challenge_id,username,proof,created_at) VALUES(?,?,?,?)",(cid,name,proof,now_text())); con.commit(); flash("Challenge completion submitted for admin review.")
        else: flash("Challenge is not active.","error")
        con.close()
    return redirect(url_for("challenges"))


@app.route("/bins")
def bins():
    stations=[{"code":"GC-01","name":"Golf Court Grass Area Bin","location":"Golf Court Grass Area","icon":"🌱"},{"code":"WP-02","name":"Walking Path Bin","location":"Walking Path","icon":"🚶"},{"code":"CF-03","name":"Cafeteria Waste Station","location":"Cafeteria","icon":"🍽️"},{"code":"EN-04","name":"Main Entrance Bin","location":"Main Entrance","icon":"🚪"}]
    return render("bins","Bin Stations",bins=stations)


@app.route("/guide")
def guide():
    items=[{"icon":"🥬","name":"Wet / Organic","examples":"Fruit and vegetable scraps, leftover food, tea leaves.","bin":"Wet waste bin"},{"icon":"🧴","name":"Plastic","examples":"Clean bottles, containers and suitable packaging. Empty and rinse where possible.","bin":"Dry / recyclable stream"},{"icon":"📄","name":"Paper","examples":"Clean paper and cardboard. Keep dry and free of food contamination.","bin":"Paper recycling"},{"icon":"🥫","name":"Metal","examples":"Empty beverage cans and clean metal packaging.","bin":"Metal recycling"},{"icon":"🍾","name":"Glass","examples":"Bottles and jars. Handle broken glass carefully and alert campus staff.","bin":"Glass collection"},{"icon":"🔋","name":"E-waste","examples":"Batteries, cables, chargers and electronic devices.","bin":"Dedicated e-waste collection"}]
    return render("guide","Segregation Guide",guide=items)


@app.route("/leaderboard")
def leaderboard():
    con=db_conn(); users=con.execute("SELECT u.username,u.points,u.department,(SELECT COUNT(*) FROM reports r WHERE r.username=u.username) reports,(SELECT COUNT(*) FROM cleanup c WHERE c.username=u.username AND c.status='Approved') cleanups FROM users u ORDER BY u.points DESC,u.username").fetchall(); depts=con.execute("SELECT department,SUM(points) points,COUNT(*) members FROM users GROUP BY department ORDER BY points DESC").fetchall(); con.close()
    return render("leaderboard","Leaderboard",leaderboard=users,departments_rank=depts)


@app.route("/notifications")
def notifications():
    name=request.args.get("name","").strip(); con=db_conn(); rows=con.execute("SELECT * FROM notifications WHERE username=? ORDER BY id DESC",(name,)).fetchall() if name else []; con.close()
    return render("notifications","Notifications",notifications=rows,name=name)


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # Only serve files from the dedicated upload directory.
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/export")
def export_csv():
    con=db_conn(); rows=con.execute("SELECT id,username,waste,location,description,status,date,anonymous,department FROM reports ORDER BY id DESC").fetchall(); con.close()
    out=io.StringIO(); writer=csv.writer(out); writer.writerow(["ID","Username","Waste","Location","Description","Status","Date","Anonymous","Department"])
    for r in rows: writer.writerow(list(r))
    return Response(out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=smart_golf_court_reports.csv"})


@app.route("/admin/login",methods=["GET","POST"])
@app.route("/admin",methods=["GET","POST"])
def admin_login():
    if session.get("admin_id") and request.method=="GET": return redirect(url_for("admin_panel"))
    if request.method=="POST":
        username=request.form.get("username","").strip(); password=request.form.get("password","")
        con=db_conn(); admin=con.execute("SELECT * FROM admins WHERE username=?",(username,)).fetchone(); con.close()
        if admin and check_password_hash(admin["password_hash"],password):
            session.clear(); session["admin_id"]=admin["id"]; session["admin_name"]=admin["username"]
            return redirect(url_for("admin_panel"))
        flash("Incorrect administrator username or password.","error")
    return render("admin_login","Admin Login")


@app.route("/admin/panel")
@admin_required
def admin_panel():
    con=db_conn(); reports=con.execute("SELECT * FROM reports ORDER BY id DESC").fetchall(); cleanup_rows=con.execute("SELECT * FROM cleanup ORDER BY id DESC").fetchall(); events=con.execute("SELECT * FROM events ORDER BY id DESC").fetchall(); entries=con.execute("SELECT ce.*,ch.title FROM challenge_entries ce JOIN challenges ch ON ch.id=ce.challenge_id ORDER BY ce.id DESC").fetchall(); signups=con.execute("SELECT es.*,e.title FROM event_signups es JOIN events e ON e.id=es.event_id ORDER BY es.id DESC").fetchall(); con.close()
    admin=db_conn(); row=admin.execute("SELECT must_change FROM admins WHERE id=?",(session["admin_id"],)).fetchone(); admin.close()
    return render("admin","Admin Control Panel",reports=reports,cleanup=cleanup_rows,events=events,entries=entries,signups=signups,a=get_analytics(),admin_name=session.get("admin_name"),must_change=bool(row["must_change"]) if row else False)


@app.route("/admin/report/<int:rid>/status",methods=["POST"])
@admin_required
def admin_report_status(rid):
    status=request.form.get("status")
    if status not in ("Pending","Cleaned"): abort(400)
    try:
        after_photo = save_image(request.files.get("after_photo"))
    except ValueError as e:
        flash(str(e), "error"); return redirect(url_for("admin_panel"))
    con=db_conn(); r=con.execute("SELECT username,status FROM reports WHERE id=?",(rid,)).fetchone()
    if not r: con.close(); flash("Report not found.","error"); return redirect(url_for("admin_panel"))
    if after_photo:
        con.execute("UPDATE reports SET status=?,after_photo=? WHERE id=?",(status,after_photo,rid))
    else:
        con.execute("UPDATE reports SET status=? WHERE id=?",(status,rid))
    con.commit(); con.close()
    notify(r["username"],f"Your report #{rid} status was changed to {status} by the administrator.")
    flash(f"Report #{rid} is now {status}.")
    return redirect(url_for("admin_panel"))


@app.route("/admin/cleanup/<int:cid>",methods=["POST"])
@admin_required
def admin_approve_cleanup(cid):
    con=db_conn(); r=con.execute("SELECT username,status FROM cleanup WHERE id=?",(cid,)).fetchone()
    if r and r["status"]=="Pending":
        con.execute("UPDATE cleanup SET status='Approved' WHERE id=?",(cid,)); con.commit(); con.close(); award_points(r["username"],"cleanup",cid,20); notify(r["username"],"Your cleanup participation was approved. 20 points awarded."); flash("Cleanup approved and 20 points awarded.")
    else: con.close(); flash("This cleanup request was already processed or not found.","error")
    return redirect(url_for("admin_panel"))


@app.route("/admin/challenge-entry/<int:eid>",methods=["POST"])
@admin_required
def admin_approve_challenge(eid):
    con=db_conn(); entry=con.execute("SELECT ce.username,ce.status,ce.challenge_id,ch.points,ch.title FROM challenge_entries ce JOIN challenges ch ON ch.id=ce.challenge_id WHERE ce.id=?",(eid,)).fetchone()
    if entry and entry["status"]=="Pending":
        con.execute("UPDATE challenge_entries SET status='Approved' WHERE id=?",(eid,)); con.commit(); con.close(); award_points(entry["username"],"challenge",eid,entry["points"]); notify(entry["username"],f"Your challenge '{entry['title']}' was approved. {entry['points']} points awarded."); flash("Challenge approved and points awarded.")
    else: con.close(); flash("Submission already processed or not found.","error")
    return redirect(url_for("admin_panel"))


@app.route("/admin/event",methods=["POST"])
@admin_required
def admin_create_event():
    title=request.form.get("title","").strip(); loc=request.form.get("location","").strip(); d=request.form.get("event_date",""); details=request.form.get("details","").strip()
    if not title: flash("Event title is required.","error")
    else:
        con=db_conn(); con.execute("INSERT INTO events(title,location,event_date,details,status,created_at) VALUES(?,?,?,?,?,?)",(title,loc,d,details,"Open",now_text())); con.commit(); con.close(); flash("Cleanup event created.")
    return redirect(url_for("admin_panel"))


@app.route("/admin/event/<int:eid>/toggle",methods=["POST"])
@admin_required
def admin_toggle_event(eid):
    con=db_conn(); e=con.execute("SELECT status FROM events WHERE id=?",(eid,)).fetchone()
    if e: con.execute("UPDATE events SET status=? WHERE id=?",("Closed" if e["status"]=="Open" else "Open",eid)); con.commit()
    con.close(); flash("Event status updated."); return redirect(url_for("admin_panel"))


@app.route("/admin/challenge",methods=["POST"])
@admin_required
def admin_create_challenge():
    title=request.form.get("title","").strip(); details=request.form.get("details","").strip(); points=max(1,min(500,int(request.form.get("points",15) or 15))); end=request.form.get("end_date","")
    if not title: flash("Challenge title is required.","error")
    else:
        con=db_conn(); con.execute("INSERT INTO challenges(title,details,points,end_date,status) VALUES(?,?,?,?,?)",(title,details,points,end,"Active")); con.commit(); con.close(); flash("Eco challenge created.")
    return redirect(url_for("admin_panel"))


@app.route("/admin/password",methods=["POST"])
@admin_required
def admin_change_password():
    current=request.form.get("current",""); new=request.form.get("new",""); confirm=request.form.get("confirm","")
    con=db_conn(); admin=con.execute("SELECT * FROM admins WHERE id=?",(session["admin_id"],)).fetchone()
    if not admin or not check_password_hash(admin["password_hash"],current): flash("Current password is incorrect.","error")
    elif len(new)<10: flash("New password must contain at least 10 characters.","error")
    elif new!=confirm: flash("New passwords do not match.","error")
    else: con.execute("UPDATE admins SET password_hash=?,must_change=0 WHERE id=?",(generate_password_hash(new),session["admin_id"])); con.commit(); flash("Admin password changed successfully.")
    con.close(); return redirect(url_for("admin_panel"))


@app.route("/admin/logout")
def admin_logout():
    session.clear(); flash("You have been logged out."); return redirect(url_for("admin_login"))


@app.errorhandler(413)
def too_large(_):
    flash("Image is too large. Maximum upload size is 5 MB.","error"); return redirect(url_for("report"))


if __name__ == "__main__":
    init_db()
    print("\n========================================")
    print(" SMART GOLF COURT - CAMPUS MANAGEMENT")
    print(" http://127.0.0.1:5000")
    print(" Admin login: http://127.0.0.1:5000/admin/login")
    print(" Initial admin: admin / ChangeMe123!")
    print(" Change the initial password after login.")
    print("========================================\n")
    app.run(debug=False)
