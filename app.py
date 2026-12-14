
import os
import sys
import sqlite3
import secrets
import hmac
import hashlib
import json
import re
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (
    Flask, request, redirect, url_for, session, flash,
    render_template_string, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from twilio.rest import Client
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "medifind.db"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("MEDIFIND_SECRET", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "webp"}

def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('customer','pharmacy','admin')),
            premium_until TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            phone TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS otp_challenges (
            id TEXT PRIMARY KEY, purpose TEXT NOT NULL, email TEXT NOT NULL,
            phone TEXT NOT NULL, email_otp_hash TEXT NOT NULL,
            sms_otp_hash TEXT NOT NULL, payload TEXT DEFAULT '',
            attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS pharmacies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            city TEXT NOT NULL,
            phone TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS medicines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            ingredient TEXT DEFAULT '',
            strength TEXT DEFAULT '',
            form TEXT DEFAULT '',
            category TEXT DEFAULT '',
            UNIQUE(name, strength, form)
        );
        CREATE TABLE IF NOT EXISTS inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pharmacy_id INTEGER NOT NULL REFERENCES pharmacies(id) ON DELETE CASCADE,
            medicine_id INTEGER NOT NULL REFERENCES medicines(id) ON DELETE CASCADE,
            quantity INTEGER NOT NULL DEFAULT 0 CHECK(quantity >= 0),
            price REAL NOT NULL CHECK(price >= 0),
            updated_at TEXT NOT NULL,
            UNIQUE(pharmacy_id, medicine_id)
        );
        CREATE TABLE IF NOT EXISTS stock_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            inventory_id INTEGER NOT NULL REFERENCES inventory(id) ON DELETE CASCADE,
            old_quantity INTEGER NOT NULL,
            new_quantity INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS enquiries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            pharmacy_id INTEGER NOT NULL REFERENCES pharmacies(id) ON DELETE CASCADE,
            medicine_id INTEGER NOT NULL REFERENCES medicines(id),
            message TEXT NOT NULL,
            response TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Pending',
            created_at TEXT NOT NULL,
            responded_at TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS medicine_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            medicine_name TEXT NOT NULL,
            strength TEXT DEFAULT '',
            city TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL
        );
        """)
        # Add phone column without deleting or replacing existing user records.
        user_columns = {row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()}
        if "phone" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN phone TEXT DEFAULT ''")
        # Existing pharmacy accounts inherit the contact number already on their profile.
        db.execute("""UPDATE users SET phone=(SELECT pharmacies.phone FROM pharmacies
            WHERE pharmacies.owner_id=users.id LIMIT 1)
            WHERE (phone IS NULL OR phone='') AND role='pharmacy'""")

        # Backward-compatible migration for databases created by the earlier version.
        user_columns = {row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()}
        if "premium_until" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN premium_until TEXT DEFAULT ''")

        # Demo catalogue and comparison data. These are illustrative records, not live stock.
        samples = [
            ("Paracetamol", "Paracetamol", "500 mg", "Tablet", "Pain and fever"),
            ("Cetirizine", "Cetirizine", "10 mg", "Tablet", "Allergy"),
            ("ORS", "Oral rehydration salts", "Standard", "Powder", "Rehydration"),
            ("Omeprazole", "Omeprazole", "20 mg", "Capsule", "Digestive health"),
            ("Vitamin C", "Ascorbic acid", "500 mg", "Tablet", "Supplement"),
            ("Azithromycin", "Azithromycin", "500 mg", "Tablet", "Antibiotic – prescription may be required"),
            ("Amoxicillin", "Amoxicillin", "500 mg", "Capsule", "Antibiotic – prescription may be required"),
            ("Ibuprofen", "Ibuprofen", "200 mg", "Tablet", "Pain and inflammation"),
            ("Pantoprazole", "Pantoprazole", "40 mg", "Tablet", "Digestive health"),
            ("Metformin", "Metformin", "500 mg", "Tablet", "Diabetes medicine"),
            ("Amlodipine", "Amlodipine", "5 mg", "Tablet", "Blood pressure medicine"),
            ("Loratadine", "Loratadine", "10 mg", "Tablet", "Allergy"),
            ("Calcium + Vitamin D3", "Calcium and Cholecalciferol", "500 mg + 400 IU", "Tablet", "Supplement"),
            ("Dextromethorphan", "Dextromethorphan", "10 mg/5 ml", "Syrup", "Cough relief"),
            ("Clotrimazole", "Clotrimazole", "1%", "Cream", "Topical antifungal")
        ]
        for item in samples:
            db.execute("INSERT OR IGNORE INTO medicines(name,ingredient,strength,form,category) VALUES(?,?,?,?,?)", item)

        demo_pharmacies = [
            ("Demo Health Pharmacy - Indiranagar", "12 Demo Main Road", "Bengaluru", "08000000001"),
            ("Demo Care Pharmacy - Koramangala", "22 Sample 5th Block", "Bengaluru", "08000000002"),
            ("Demo Medico - Jayanagar", "8 Example 4th Block", "Bengaluru", "08000000003"),
            ("Demo Wellness Pharmacy - Whitefield", "41 Test Market Road", "Bengaluru", "08000000004"),
            ("Demo Life Pharmacy - Malleshwaram", "6 Sample Sampige Road", "Bengaluru", "08000000005"),
            ("Demo Plus Pharmacy - HSR Layout", "19 Example Sector 2", "Bengaluru", "08000000006")
        ]
        base_prices = [22, 35, 28, 48, 65, 95, 82, 30, 42, 38, 26, 32, 75, 58, 44]
        med_rows = [db.execute("SELECT id,name FROM medicines WHERE name=?", (item[0],)).fetchone() for item in samples]
        for idx, (pname, address, city, phone) in enumerate(demo_pharmacies):
            email = f"demo.pharmacy{idx+1}@medifind.invalid"
            owner = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
            if not owner:
                cur = db.execute("INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                                 (pname, email, generate_password_hash(secrets.token_urlsafe(24)), "pharmacy", now()))
                owner_id = cur.lastrowid
            else:
                owner_id = owner["id"]
            pharmacy = db.execute("SELECT id FROM pharmacies WHERE owner_id=?", (owner_id,)).fetchone()
            if not pharmacy:
                cur = db.execute("INSERT INTO pharmacies(owner_id,name,address,city,phone,verified,created_at) VALUES(?,?,?,?,?,1,?)",
                                 (owner_id, pname, address, city, phone, now()))
                pharmacy_id = cur.lastrowid
            else:
                pharmacy_id = pharmacy["id"]
            for midx, med in enumerate(med_rows[:15]):
                price = round(base_prices[midx] * (0.91 + idx * 0.035 + (midx % 3) * 0.025), 2)
                db.execute("INSERT OR IGNORE INTO inventory(pharmacy_id,medicine_id,quantity,price,updated_at) VALUES(?,?,?,?,?)",
                           (pharmacy_id, med["id"], 8 + ((idx * 7 + midx * 3) % 31), price, now()))

        # Ensure seeded pharmacy accounts also have the phone used by OTP login.
        db.execute("""UPDATE users SET phone=(SELECT pharmacies.phone FROM pharmacies
            WHERE pharmacies.owner_id=users.id LIMIT 1)
            WHERE role='pharmacy' AND (phone IS NULL OR phone='')""")

def current_user():
    return session.get("user")

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if current_user()["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]

@app.before_request
def protect_posts():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Your form session expired. Refresh the page and try again.")

def money(value):
    return f"₹{float(value):,.2f}"

app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["money"] = money

CSS = """
:root{--green:#087f5b;--green2:#10a37f;--ink:#172b26;--muted:#71817b;--bg:#f4f8f6;--line:#e4ece8;--white:#fff;--red:#c0392b;--amber:#a96b08}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
a{color:inherit;text-decoration:none}button,input,select,textarea{font:inherit}.nav{height:72px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 max(5%,calc((100% - 1180px)/2));position:sticky;top:0;z-index:5}
.brand{font-weight:850;font-size:23px;letter-spacing:-1px;color:var(--green);display:flex;gap:9px;align-items:center}.brand-mark{width:34px;height:34px;border-radius:11px;background:linear-gradient(135deg,#0b8d67,#28bd91);color:#fff;display:grid;place-items:center;font-size:19px}
.navlinks{display:flex;gap:20px;align-items:center;color:#53635d;font-size:14px}.navlinks a:hover{color:var(--green)}.wrap{max-width:1180px;margin:0 auto;padding:32px 22px 70px}
.hero{background:linear-gradient(120deg,#063f35,#087f5b 65%,#16a47d);border-radius:26px;padding:54px;color:#fff;display:grid;grid-template-columns:1.3fr .7fr;gap:24px;align-items:center;overflow:hidden;box-shadow:0 18px 45px #0b68451c}
.hero h1{font-size:clamp(34px,5vw,56px);line-height:1.05;letter-spacing:-2px;margin:12px 0}.hero p{font-size:17px;color:#d9f5e9;max-width:610px;line-height:1.7}.hero-art{font-size:115px;text-align:center;filter:drop-shadow(0 15px 18px #003e3155)}.eyebrow{font-size:12px;text-transform:uppercase;letter-spacing:1.7px;font-weight:800;color:#baf2dc}
.btn{border:0;border-radius:11px;padding:11px 17px;background:var(--green);color:#fff;font-weight:700;cursor:pointer;display:inline-flex;justify-content:center;align-items:center;gap:8px}.btn:hover{filter:brightness(.94);transform:translateY(-1px)}.btn-light{background:#fff;color:var(--green)}.btn-outline{background:#fff;color:var(--green);border:1px solid #b8d9cb}.btn-danger{background:#fff0ef;color:#b33b32}.btn-small{padding:8px 11px;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px}.grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}.card{background:#fff;border:1px solid var(--line);border-radius:18px;padding:22px;box-shadow:0 7px 22px #153d2c08}.card h3{margin:0 0 8px;font-size:17px}.muted{color:var(--muted)}.small{font-size:12px}.stat{font-size:30px;font-weight:850;letter-spacing:-1px;margin:6px 0}.stat-icon{width:42px;height:42px;border-radius:13px;background:#e8f7f0;display:grid;place-items:center;font-size:20px}
.section-head{display:flex;justify-content:space-between;align-items:end;gap:14px;margin:32px 0 16px}.section-head h2{margin:0;font-size:25px;letter-spacing:-.7px}.form-card{max-width:620px;margin:24px auto;background:#fff;padding:30px;border:1px solid var(--line);border-radius:22px;box-shadow:0 15px 45px #153d2c0c}
label{display:block;font-size:13px;font-weight:700;margin:14px 0 7px}input,select,textarea{width:100%;padding:12px 13px;border:1px solid #dce7e1;border-radius:10px;background:#fff;outline:none;color:var(--ink)}input:focus,select:focus,textarea:focus{border-color:#39a982;box-shadow:0 0 0 3px #10a37f18}textarea{min-height:90px;resize:vertical}.form-row{display:grid;grid-template-columns:1fr 1fr;gap:13px}
.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:14px;background:#fff}table{width:100%;border-collapse:collapse;min-width:650px}th,td{text-align:left;padding:13px 15px;border-bottom:1px solid #edf1ee;font-size:13px}th{background:#f8fbf9;color:#62736b;font-size:11px;text-transform:uppercase;letter-spacing:.7px}tr:last-child td{border-bottom:0}
.badge{display:inline-block;border-radius:30px;padding:5px 9px;font-size:11px;font-weight:800;background:#edf3ef;color:#56645d}.good{background:#e4f7ed;color:#08784f}.warn{background:#fff4df;color:#99620a}.bad{background:#ffeded;color:#b33b32}.blue{background:#eaf2ff;color:#3563a8}
.flash{padding:12px 15px;border-radius:11px;margin:0 0 12px;background:#eaf7f0;color:#08784f;font-size:14px}.flash.warning{background:#fff4df;color:#93600b}.flash.error{background:#ffeded;color:#b33b32}
.searchbar{display:flex;gap:9px}.searchbar input{flex:1}.pharmacy-card{display:flex;justify-content:space-between;gap:15px;align-items:start}.pharmacy-card+.pharmacy-card{border-top:1px solid var(--line);padding-top:17px;margin-top:17px}
.empty{padding:35px;text-align:center;color:var(--muted)}.empty-icon{font-size:38px;margin-bottom:8px}.footer{text-align:center;color:#84918b;font-size:12px;padding:26px}
.back-row{margin:0 0 16px}.back-btn{background:#fff;color:var(--green);border:1px solid #cfe1d8;border-radius:10px;padding:9px 13px;font-weight:700;cursor:pointer}.chat-answer{white-space:pre-line;background:#f0faf5;border:1px solid #d6eee2;border-radius:14px;padding:16px;line-height:1.65}.premium{background:linear-gradient(120deg,#34205f,#7953c8);color:#fff}.premium p{color:#eee6ff}.pill{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);border-radius:30px;padding:7px 11px;font-size:12px;color:#5d6c65}
@media(max-width:800px){.hero{grid-template-columns:1fr;padding:34px}.hero-art{display:none}.grid{grid-template-columns:1fr 1fr}.navlinks{gap:10px}.navlinks .hide-mobile{display:none}}
@media(max-width:560px){.wrap{padding:20px 14px 50px}.nav{padding:0 14px;height:64px}.brand{font-size:20px}.grid,.grid-2,.form-row{grid-template-columns:1fr}.hero{border-radius:18px;padding:28px 22px}.hero h1{font-size:37px}.section-head{align-items:start;flex-direction:column}.form-card{padding:22px 17px}.searchbar{flex-direction:column}}
"""

BASE = r"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} · MediFind</title><style>{{ css|safe }}</style></head><body>
<nav class="nav"><a class="brand" href="{{ url_for('home') }}"><span class="brand-mark">✚</span>MediFind</a>
<div class="navlinks">
{% if user %}
<a href="{{ url_for('dashboard') }}">Dashboard</a>
{% if user.role == 'customer' %}<a href="{{ url_for('search') }}">Find medicine</a><a href="{{ url_for('premium') }}">Premium</a><a href="{{ url_for('health_assistant') }}">Health assistant</a>{% endif %}
{% if user.role == 'pharmacy' %}<a href="{{ url_for('inventory') }}">Inventory</a><a href="{{ url_for('pharmacy_enquiries') }}">Enquiries</a>{% endif %}
{% if user.role == 'admin' %}<a href="{{ url_for('admin_dashboard') }}">Admin</a>{% endif %}
<span class="hide-mobile">{{ user.name }}</span><a class="btn btn-small" href="{{ url_for('logout') }}">Log out</a>
{% else %}<a href="{{ url_for('login') }}">Log in</a><a class="btn btn-small" href="{{ url_for('register') }}">Get started</a>{% endif %}
</div></nav>
<main class="wrap">
<div class="back-row"><button class="back-btn" type="button" onclick="if(history.length>1){history.back()}else{location.href='{{ url_for('dashboard') if user else url_for('home') }}'}">← Back</button></div>
{% with messages = get_flashed_messages(with_categories=true) %}{% for category,message in messages %}<div class="flash {{ category }}">{{ message }}</div>{% endfor %}{% endwith %}
{{ content|safe }}
</main><script>function mfBack(){if(history.length>1){history.back()}else{location.href="/"}}</script><div class="footer">MediFind · Medicine availability discovery platform · Always confirm stock and price with the pharmacy.</div>
</body></html>
"""

def page(title, template, **context):
    inner = render_template_string(template, **context)
    return render_template_string(BASE, title=title, content=inner, css=CSS, user=current_user())

HOME = r"""
<section class="hero"><div><div class="eyebrow">A smarter way to find medicines</div><h1>Find your medicine.<br>Find your pharmacy.</h1>
<p>Search medicine availability across participating pharmacies before you travel. Compare reported stock, check update times and contact the pharmacy directly.</p>
<a class="btn btn-light" href="{{ url_for('search') }}">Search medicines →</a> <a class="btn" style="background:#ffffff20;border:1px solid #ffffff55" href="{{ url_for('register') }}">Join MediFind</a></div><div class="hero-art">💊</div></section>
<div class="section-head"><div><h2>How MediFind helps</h2><div class="muted">A simple connection between customers and local pharmacies.</div></div></div>
<div class="grid">
<div class="card"><div class="stat-icon">🔎</div><h3>Search once</h3><p class="muted">Find matching medicine listings by name, ingredient, strength or form.</p></div>
<div class="card"><div class="stat-icon">🏪</div><h3>Compare pharmacies</h3><p class="muted">See participating pharmacies, listed prices and reported stock quantities.</p></div>
<div class="card"><div class="stat-icon">🕒</div><h3>Check freshness</h3><p class="muted">See when stock was last updated and contact the pharmacy to confirm.</p></div>
</div>
<div class="section-head"><div><h2>Get started</h2><div class="muted">Choose the account that matches how you use MediFind.</div></div></div>
<div class="grid-2"><div class="card"><h3>🙋 I'm looking for medicine</h3><p class="muted">Search listings, contact pharmacies and request medicines that are not currently listed.</p><a class="btn" href="{{ url_for('register', role='customer') }}">Create customer account</a></div>
<div class="card"><h3>🏥 I manage a pharmacy</h3><p class="muted">Register your pharmacy, maintain inventory and respond to customer enquiries.</p><a class="btn btn-outline" href="{{ url_for('register', role='pharmacy') }}">Register pharmacy</a></div></div>
"""

REGISTER = r"""
<div class="form-card"><div class="eyebrow" style="color:#0b8c65">Join MediFind</div><h1 style="margin:7px 0">Create your account</h1><p class="muted">Choose the account type that fits you.</p>
<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<label>Full name / Contact person</label><input name="name" required maxlength="100" placeholder="Your name">
<label>Email address</label><input type="email" name="email" required maxlength="120" placeholder="you@example.com">
<label>Mobile number with country code</label><input type="tel" name="phone" required maxlength="16" pattern="\+[1-9][0-9]{7,14}" placeholder="+919876543210">
<div class="muted small">Both email and mobile number will be verified using OTP.</div>
<label>Password (minimum 8 characters)</label><input type="password" name="password" required minlength="8">
<label>Account type</label><select name="role" id="role" onchange="document.getElementById('pharmacy-fields').style.display=this.value==='pharmacy'?'block':'none'">
<option value="customer" {% if selected_role=='customer' %}selected{% endif %}>Customer</option><option value="pharmacy" {% if selected_role=='pharmacy' %}selected{% endif %}>Pharmacy</option></select>
<div id="pharmacy-fields" style="display:{{ 'block' if selected_role=='pharmacy' else 'none' }}">
<label>Pharmacy name</label><input name="pharmacy_name" maxlength="150" placeholder="Pharmacy name">
<label>Street address</label><input name="address" maxlength="250" placeholder="Shop address">
<div class="form-row"><div><label>City / Area</label><input name="city" maxlength="100" placeholder="Bengaluru"></div><div><label>Pharmacy contact phone</label><input name="pharmacy_phone" maxlength="20" placeholder="Contact number"></div></div>
</div><button class="btn" style="width:100%;margin-top:20px">Create account</button></form>
<p class="muted small">Already registered? <a style="color:#087f5b;font-weight:700" href="{{ url_for('login') }}">Log in</a></p></div>
"""

LOGIN = r"""
<div class="form-card"><div class="eyebrow" style="color:#0b8c65">Welcome back</div><h1 style="margin:7px 0">Log in to MediFind</h1><p class="muted">Access your medicine search or pharmacy workspace.</p>
<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><label>Email address</label><input type="email" name="email" required><label>Password</label><input type="password" name="password" required><button class="btn" style="width:100%;margin-top:20px">Log in</button></form>
<p class="muted small"><a style="color:#087f5b;font-weight:700" href="{{ url_for('forgot_password') }}">Forgot password?</a></p>
<p class="muted small">New to MediFind? <a style="color:#087f5b;font-weight:700" href="{{ url_for('register') }}">Create an account</a></p></div>
"""

OTP_VERIFY = r"""
<div class="form-card"><div class="eyebrow" style="color:#0b8c65">🔐 Two-channel verification</div>
<h1 style="margin:7px 0">Verify your identity</h1><p class="muted">Enter the 6-digit codes sent to your email and mobile number.</p>
<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><input type="hidden" name="challenge_id" value="{{ challenge_id }}">
<label>Email OTP</label><input name="email_otp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required>
<label>SMS OTP</label><input name="sms_otp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required>
<button class="btn" style="width:100%;margin-top:20px">Verify and continue</button></form>
<p class="muted small">Codes expire in 5 minutes.</p></div>
"""

FORGOT_PASSWORD = r"""
<div class="form-card"><h1>Forgot password?</h1><p class="muted">Enter the email and mobile number registered to your account.</p>
<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<label>Email address</label><input type="email" name="email" required>
<label>Mobile number with country code</label><input type="tel" name="phone" required pattern="\+[1-9][0-9]{7,14}" placeholder="+919876543210">
<button class="btn" style="width:100%;margin-top:20px">Send OTPs</button></form></div>
"""

RESET_PASSWORD = r"""
<div class="form-card"><h1>Set a new password</h1>
<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<label>New password</label><input type="password" name="password" minlength="8" maxlength="128" required>
<label>Confirm password</label><input type="password" name="confirm_password" minlength="8" maxlength="128" required>
<button class="btn" style="width:100%;margin-top:20px">Reset password</button></form></div>
"""

SEARCH = r"""
<div class="section-head"><div><div class="eyebrow" style="color:#0b8c65">Medicine discovery</div><h2>Find medicine availability</h2><div class="muted">Compare the lowest listed prices first. All preloaded pharmacies, prices and stock are illustrative demo data — confirm real availability directly.</div></div></div>
<form class="card" method="get" action="{{ url_for('search') }}"><div class="form-row"><div><label>Medicine name or ingredient</label><input name="q" value="{{ q }}" placeholder="e.g. Paracetamol"></div><div><label>City / area (optional)</label><input name="city" value="{{ city }}" placeholder="e.g. Bengaluru"></div></div><button class="btn" style="margin-top:15px">Search medicines</button></form>
{% if q %}
<div class="section-head"><div><h2>Search results</h2><div class="muted">{{ results|length }} matching listing(s) for “{{ q }}”</div></div></div>
{% if results %}<div class="card">
{% for r in results %}<div class="pharmacy-card"><div><h3>{{ r.medicine_name }} <span class="muted" style="font-weight:500">{{ r.strength }} {{ r.form }}</span></h3><strong>{{ r.pharmacy_name }}</strong><div class="muted small">{{ r.address }}, {{ r.city }}</div><div class="small" style="margin-top:8px">Ingredient: {{ r.ingredient or 'Not specified' }} · {{ r.category or 'Uncategorised' }}</div><div class="small muted">Updated: {{ r.updated_at|replace('T',' ') }}</div>
{% if r.age_hours < 24 %}<span class="badge good">Recently updated</span>{% elif r.age_hours < 72 %}<span class="badge warn">Update is ageing</span>{% else %}<span class="badge bad">Unverified – stale listing</span>{% endif %}
</div><div style="text-align:right;min-width:115px"><div class="stat" style="font-size:21px">{{ money(r.price) }}</div>{% if premium_active %}<div class="small" style="color:#087f5b;font-weight:800">Plus price: {{ money(r.price * 0.95) }} (5% demo offer)</div>{% endif %}{% if r.quantity > 0 and r.age_hours < 72 %}<span class="badge good">{{ r.quantity }} reported</span>{% elif r.quantity > 0 %}<span class="badge warn">Old stock data</span>{% else %}<span class="badge bad">Out of stock</span>{% endif %}
{% if user and user.role=='customer' %}<form method="post" action="{{ url_for('enquiry', inventory_id=r.inventory_id) }}"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><button class="btn btn-small" style="margin-top:10px">Ask pharmacy</button></form>{% else %}<a class="btn btn-small" style="margin-top:10px" href="tel:{{ r.phone }}">Call pharmacy</a>{% endif %}
<div class="small muted" style="margin-top:5px">{{ r.phone }}</div></div></div>{% endfor %}</div>
{% else %}<div class="card empty"><div class="empty-icon">🔍</div><h3>No matching listings found</h3><p>Try another spelling or submit a medicine request.</p></div>{% endif %}
{% if user and user.role=='customer' %}<div class="card" style="margin-top:18px"><h3>Can't find your medicine?</h3><form method="post" action="{{ url_for('medicine_request') }}"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><div class="form-row"><div><label>Medicine name</label><input name="medicine_name" required value="{{ q }}"></div><div><label>Strength (optional)</label><input name="strength" placeholder="e.g. 500 mg"></div></div><label>City / area</label><input name="request_city" value="{{ city }}" placeholder="Your area"><label>Additional details (optional)</label><textarea name="notes" maxlength="500" placeholder="Any useful details"></textarea><button class="btn" style="margin-top:12px">Submit medicine request</button></form></div>{% endif %}
{% endif %}
"""

CUSTOMER = r"""
<div class="section-head"><div><div class="eyebrow" style="color:#0b8c65">Customer workspace</div><h2>Hello, {{ user.name }} 👋</h2><div class="muted">Search medicine listings and manage your enquiries.</div></div><a class="btn" href="{{ url_for('search') }}">＋ Find medicine</a></div>
<div class="grid"><div class="card"><div class="muted small">My enquiries</div><div class="stat">{{ enquiry_count }}</div><div class="muted small">Questions sent to pharmacies</div></div><div class="card"><div class="muted small">Medicine requests</div><div class="stat">{{ request_count }}</div><div class="muted small">Requests submitted by you</div></div><div class="card"><div class="muted small">Quick action</div><div style="margin:12px 0">Search current reported stock</div><a class="btn btn-small" href="{{ url_for('search') }}">Search now →</a></div></div>
<div class="grid-2" style="margin-top:18px"><div class="card premium"><div class="eyebrow">✨ MediFind Plus</div><h2 style="margin:8px 0">Premium customer experience</h2><p>Demo membership perks: priority enquiry handling, delivery-priority flag at participating pharmacies, and member-only offer tags.</p><a class="btn btn-light" href="{{ url_for('premium') }}">{{ 'View membership' if premium_active else 'Explore Premium' }}</a></div><div class="card"><div class="stat-icon">🤖</div><h3>Health information assistant</h3><p class="muted">Describe a symptom to receive general health information, safety guidance and advice on when to seek professional care. It does not prescribe medicines.</p><a class="btn btn-outline" href="{{ url_for('health_assistant') }}">Open assistant →</a></div></div>
<div class="section-head"><div><h2>Recent enquiries</h2></div></div>
{% if enquiries %}<div class="table-wrap"><table><tr><th>Pharmacy</th><th>Medicine</th><th>Status</th><th>Response</th><th>Date</th></tr>{% for e in enquiries %}<tr><td>{{ e.pharmacy_name }}</td><td>{{ e.medicine_name }}</td><td><span class="badge {{ 'good' if e.status=='Responded' else 'warn' }}">{{ e.status }}</span></td><td>{{ e.response or 'Awaiting response' }}</td><td>{{ e.created_at[:10] }}</td></tr>{% endfor %}</table></div>{% else %}<div class="card empty">No enquiries yet. Search for a medicine and contact a pharmacy.</div>{% endif %}
<div class="section-head"><div><h2>My medicine requests</h2></div></div>
{% if requests %}<div class="table-wrap"><table><tr><th>Medicine</th><th>Strength</th><th>Area</th><th>Status</th><th>Date</th></tr>{% for r in requests %}<tr><td>{{ r.medicine_name }}</td><td>{{ r.strength }}</td><td>{{ r.city }}</td><td><span class="badge">{{ r.status }}</span></td><td>{{ r.created_at[:10] }}</td></tr>{% endfor %}</table></div>{% else %}<div class="card empty">No medicine requests submitted.</div>{% endif %}
"""

PHARMACY = r"""
<div class="section-head"><div><div class="eyebrow" style="color:#0b8c65">Pharmacy workspace</div><h2>{{ pharmacy.name }}</h2><div class="muted">{{ pharmacy.address }}, {{ pharmacy.city }} · {{ pharmacy.phone }}</div></div><span class="badge {{ 'good' if pharmacy.verified else 'warn' }}">{{ 'Verified pharmacy' if pharmacy.verified else 'Awaiting admin verification' }}</span></div>
{% if not pharmacy.verified %}<div class="flash warning">Your pharmacy profile is awaiting administrator verification. Your listings will not appear in customer search until approved.</div>{% endif %}
<div class="grid"><div class="card"><div class="muted small">Inventory items</div><div class="stat">{{ inventory|length }}</div></div><div class="card"><div class="muted small">Low stock</div><div class="stat">{{ low_stock }}</div><div class="muted small">Quantity 5 or below</div></div><div class="card"><div class="muted small">Pending enquiries</div><div class="stat">{{ pending }}</div></div></div>
<div class="section-head"><div><h2>Add or update inventory</h2><div class="muted">Use the same name, strength and form to update an existing listing.</div></div></div>
<div class="card"><form method="post" action="{{ url_for('save_inventory') }}"><input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<div class="form-row"><div><label>Medicine name *</label><input name="name" required placeholder="e.g. Paracetamol"></div><div><label>Active ingredient</label><input name="ingredient" placeholder="e.g. Paracetamol"></div></div>
<div class="form-row"><div><label>Strength *</label><input name="strength" required placeholder="e.g. 500 mg"></div><div><label>Dosage form *</label><select name="form" required><option value="">Choose form</option><option>Tablet</option><option>Capsule</option><option>Syrup</option><option>Injection</option><option>Powder</option><option>Cream</option><option>Drops</option><option>Other</option></select></div></div>
<div class="form-row"><div><label>Category</label><input name="category" placeholder="e.g. Pain relief"></div><div><label>Quantity *</label><input type="number" name="quantity" min="0" required></div></div>
<label>Listed price (₹) *</label><input type="number" name="price" min="0.01" step="0.01" required><button class="btn" style="margin-top:16px">Save inventory</button></form></div>
<div class="section-head"><div><h2>Your inventory</h2></div></div>
{% if inventory %}<div class="table-wrap"><table><tr><th>Medicine</th><th>Strength / Form</th><th>Quantity</th><th>Price</th><th>Last updated</th></tr>{% for i in inventory %}<tr><td>{{ i.name }}</td><td>{{ i.strength }} / {{ i.form }}</td><td><span class="badge {{ 'bad' if i.quantity==0 else ('warn' if i.quantity<=5 else 'good') }}">{{ i.quantity }}</span></td><td>{{ money(i.price) }}</td><td>{{ i.updated_at[:16].replace('T',' ') }}</td></tr>{% endfor %}</table></div>{% else %}<div class="card empty">Your inventory is empty. Add your first medicine above.</div>{% endif %}
"""

ENQUIRIES = r"""
<div class="section-head"><div><div class="eyebrow" style="color:#0b8c65">Customer communication</div><h2>Customer enquiries</h2><div class="muted">Respond to availability questions from customers.</div></div></div>
{% if enquiries %}<div class="grid-2">{% for e in enquiries %}<div class="card"><div style="display:flex;justify-content:space-between;gap:10px"><h3>{{ e.medicine_name }} {{ e.strength }}</h3><span class="badge {{ 'good' if e.status=='Responded' else 'warn' }}">{{ e.status }}</span></div><p class="muted small">From {{ e.customer_name }} · {{ e.created_at[:16].replace('T',' ') }}</p>{% if e.message.startswith('[PREMIUM PRIORITY') %}<span class="badge blue">✨ Premium priority</span>{% endif %}<p>{{ e.message }}</p>{% if e.response %}<div class="flash">Your response: {{ e.response }}</div>{% endif %}<form method="post" action="{{ url_for('respond_enquiry', enquiry_id=e.id) }}"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><label>Response to customer</label><textarea name="response" required maxlength="500" placeholder="Confirm availability, price or other details">{{ e.response }}</textarea><button class="btn btn-small" style="margin-top:10px">Send response</button></form></div>{% endfor %}</div>{% else %}<div class="card empty">No customer enquiries yet.</div>{% endif %}
"""

ADMIN = r"""
<div class="section-head"><div><div class="eyebrow" style="color:#0b8c65">Platform administration</div><h2>Admin overview</h2><div class="muted">Review pharmacy registrations and monitor platform activity.</div></div></div>
<div class="grid"><div class="card"><div class="muted small">Registered users</div><div class="stat">{{ users }}</div></div><div class="card"><div class="muted small">Pharmacies</div><div class="stat">{{ pharmacies|length }}</div></div><div class="card"><div class="muted small">Inventory listings</div><div class="stat">{{ listings }}</div></div></div>
<div class="section-head"><div><h2>Pharmacy verification</h2><div class="muted">Only verified pharmacies appear in customer search.</div></div></div>
{% if pharmacies %}<div class="table-wrap"><table><tr><th>Pharmacy</th><th>Location</th><th>Contact</th><th>Owner email</th><th>Status</th><th>Action</th></tr>{% for p in pharmacies %}<tr><td>{{ p.name }}</td><td>{{ p.address }}, {{ p.city }}</td><td>{{ p.phone }}</td><td>{{ p.email }}</td><td><span class="badge {{ 'good' if p.verified else 'warn' }}">{{ 'Verified' if p.verified else 'Pending' }}</span></td><td>{% if not p.verified %}<form method="post" action="{{ url_for('verify_pharmacy', pharmacy_id=p.id) }}"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><button class="btn btn-small">Verify</button></form>{% else %}—{% endif %}</td></tr>{% endfor %}</table></div>{% else %}<div class="card empty">No pharmacies registered yet.</div>{% endif %}
"""


PREMIUM = r"""
<div class="card premium"><div class="eyebrow">✨ MediFind Plus</div><h1 style="margin:8px 0">A little more care. A lot more convenience.</h1><p>Illustrative membership for the project demo. Benefits depend on participating pharmacies and local delivery coverage.</p><div class="grid-2"><div><h3>🚀 Priority delivery requests</h3><p>Premium orders can be marked for priority handling by participating pharmacies. Delivery timing is confirmed by the pharmacy.</p></div><div><h3>🏷️ Member offers</h3><p>Demo offer: 5% off eligible listed items, subject to pharmacy participation and applicable terms.</p></div><div><h3>⚡ Faster enquiry handling</h3><p>Premium enquiries receive a priority label in this prototype.</p></div><div><h3>💚 Premium support</h3><p>Dedicated membership status and access to member-only offer labels.</p></div></div></div>
<div class="card" style="margin-top:18px"><h2>{{ 'Your Premium membership is active' if active else 'Unlock MediFind Plus' }}</h2><p class="muted">{{ ('Active until ' ~ until[:10]) if active else 'Activate the demo membership for 30 days. No real payment is collected.' }}</p>{% if not active %}<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><button class="btn">Activate demo Premium · ₹99 / 30 days</button></form>{% else %}<span class="badge good">Premium active</span>{% endif %}<p class="small muted" style="margin-top:12px">Academic prototype only: payment is simulated. Discounts and delivery speed are not guaranteed real-world services.</p></div>
"""

HEALTH_ASSISTANT = r"""
<div class="section-head"><div><div class="eyebrow" style="color:#0b8c65">🤖 Health information assistant</div><h2>Tell me what you're experiencing</h2><div class="muted">Get general guidance and safety information — not a diagnosis or prescription.</div></div></div>
<div class="card"><form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}"><label>Describe your symptoms</label><textarea name="symptoms" required maxlength="1200" placeholder="Example: I have had a mild headache since this morning..."></textarea><button class="btn" style="margin-top:12px">Get general guidance</button></form></div>
{% if answer %}<div class="card" style="margin-top:18px"><h3>Assistant response</h3><div class="chat-answer">{{ answer }}</div></div>{% endif %}
<div class="card" style="margin-top:18px"><h3>Important safety note</h3><p class="muted">This prototype does not diagnose illness, recommend or select medicines, calculate doses, or check drug interactions. For medicine choices, consult a registered doctor or pharmacist who can consider your age, medical history, allergies, pregnancy status and current medicines. For severe or rapidly worsening symptoms, seek urgent medical care.</p></div>
"""

@app.template_filter("unused")
def unused_filter(value):
    return value

@app.route("/")
def home():
    return page("Home", HOME)

# -------------------- OTP AUTHENTICATION --------------------
OTP_EXPIRY_MINUTES = 5
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_SECONDS = 60


def valid_mobile(phone):
    return bool(re.fullmatch(r"\+[1-9]\d{7,14}", phone or ""))


def otp_digest(challenge_id, channel, code):
    msg = f"{challenge_id}:{channel}:{code}".encode()
    return hmac.new(app.secret_key.encode(), msg, hashlib.sha256).hexdigest()


def send_email_otp(email, code, purpose):
    sender = os.environ.get("SMTP_EMAIL")
    password = os.environ.get("SMTP_PASSWORD")
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com")
    port = int(os.environ.get("SMTP_PORT", "587"))
    if not sender or not password:
        raise RuntimeError("Set SMTP_EMAIL and SMTP_PASSWORD in your environment.")
    msg = EmailMessage()
    msg["Subject"] = "MediFind verification code"
    msg["From"] = sender
    msg["To"] = email
    msg.set_content(f"Your MediFind {purpose.replace('-', ' ')} OTP is {code}. It expires in 5 minutes. Do not share it.")
    with smtplib.SMTP(host, port, timeout=20) as server:
        server.starttls()
        server.login(sender, password)
        server.send_message(msg)


def send_sms_otp(phone, code):
    sid = os.environ.get("TWILIO_ACCOUNT_SID")
    token = os.environ.get("TWILIO_AUTH_TOKEN")
    sender = os.environ.get("TWILIO_PHONE_NUMBER")
    if not all([sid, token, sender]):
        raise RuntimeError("Twilio credentials are not configured.")
    Client(sid, token).messages.create(
        body=f"Your MediFind OTP is {code}. It expires in 5 minutes. Do not share it.",
        from_=sender, to=phone
    )


def create_otp_challenge(purpose, email, phone, payload=None):
    challenge_id = secrets.token_urlsafe(32)
    email_code = f"{secrets.randbelow(1000000):06d}"
    sms_code = f"{secrets.randbelow(1000000):06d}"
    created = datetime.now().astimezone()
    expires = created + timedelta(minutes=OTP_EXPIRY_MINUTES)
    with get_db() as db:
        last = db.execute("SELECT created_at FROM otp_challenges WHERE email=? ORDER BY created_at DESC LIMIT 1", (email,)).fetchone()
        if last:
            try:
                if (created - datetime.fromisoformat(last["created_at"])).total_seconds() < OTP_RESEND_SECONDS:
                    return None, "Please wait 60 seconds before requesting another OTP."
            except ValueError:
                pass
        db.execute("DELETE FROM otp_challenges WHERE expires_at < ? OR consumed=1", (created.isoformat(),))
        db.execute("""INSERT INTO otp_challenges
            (id,purpose,email,phone,email_otp_hash,sms_otp_hash,payload,attempts,created_at,expires_at,consumed)
            VALUES(?,?,?,?,?,?,?,0,?,?,0)""",
            (challenge_id,purpose,email,phone,otp_digest(challenge_id,"email",email_code),
             otp_digest(challenge_id,"sms",sms_code),json.dumps(payload or {}),created.isoformat(),expires.isoformat()))
    try:
        send_email_otp(email,email_code,purpose)
        send_sms_otp(phone,sms_code)
    except Exception:
        app.logger.exception("OTP delivery failed")
        with get_db() as db:
            db.execute("DELETE FROM otp_challenges WHERE id=?", (challenge_id,))
        return None, "OTP delivery failed. Check SMTP and Twilio settings."
    return challenge_id, None


def verify_otp_challenge(challenge_id,email_code,sms_code):
    with get_db() as db:
        row=db.execute("SELECT * FROM otp_challenges WHERE id=?",(challenge_id,)).fetchone()
        if not row: return None,"Verification session not found. Start again."
        if row["consumed"]: return None,"These OTPs have already been used."
        if datetime.now().astimezone() >= datetime.fromisoformat(row["expires_at"]):
            db.execute("DELETE FROM otp_challenges WHERE id=?",(challenge_id,))
            return None,"OTP expired. Start again."
        if row["attempts"] >= OTP_MAX_ATTEMPTS: return None,"Maximum attempts reached. Start again."
        ok1=hmac.compare_digest(otp_digest(challenge_id,"email",email_code),row["email_otp_hash"])
        ok2=hmac.compare_digest(otp_digest(challenge_id,"sms",sms_code),row["sms_otp_hash"])
        if not (ok1 and ok2):
            db.execute("UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?",(challenge_id,))
            return None,"One or both OTPs are incorrect."
        db.execute("UPDATE otp_challenges SET consumed=1 WHERE id=?",(challenge_id,))
        return dict(row),None


@app.route("/register", methods=["GET", "POST"])
def register():
    selected_role=request.args.get("role","customer")
    if request.method=="POST":
        name=request.form.get("name","").strip()
        email=request.form.get("email","").strip().lower()
        phone=request.form.get("phone","").strip()
        password=request.form.get("password","")
        role=request.form.get("role","customer")
        if role not in ("customer","pharmacy"):
            flash("Invalid account type.","error"); return redirect(url_for("register"))
        if not name or not email or len(password)<8 or not valid_mobile(phone):
            flash("Enter all required details, a valid international mobile number and a password of at least 8 characters.","error")
            return redirect(url_for("register",role=role))
        pharmacy={}
        if role=="pharmacy":
            pharmacy={"pharmacy_name":request.form.get("pharmacy_name","").strip(),"address":request.form.get("address","").strip(),
                      "city":request.form.get("city","").strip(),"phone":request.form.get("pharmacy_phone","").strip()}
            if not all(pharmacy.values()):
                flash("Please complete all pharmacy details.","error"); return redirect(url_for("register",role=role))
        with get_db() as db:
            exists=db.execute("SELECT id FROM users WHERE lower(email)=lower(?) OR phone=?",(email,phone)).fetchone()
        if exists:
            flash("That email address or mobile number is already registered.","error"); return redirect(url_for("register",role=role))
        payload={"name":name,"password_hash":generate_password_hash(password),"role":role,"pharmacy":pharmacy}
        cid,error=create_otp_challenge("registration",email,phone,payload)
        if error:
            flash(error,"error"); return redirect(url_for("register",role=role))
        flash("Verification codes sent to your email and mobile number.")
        return redirect(url_for("verify_otp",challenge_id=cid))
    return page("Register",REGISTER,selected_role=selected_role)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method=="POST":
        email=request.form.get("email","").strip().lower(); password=request.form.get("password","")
        with get_db() as db:
            user=db.execute("SELECT * FROM users WHERE lower(email)=lower(?)",(email,)).fetchone()
        if not user or not check_password_hash(user["password_hash"],password):
            flash("Invalid email or password.","error"); return page("Log in",LOGIN)
        phone=(user["phone"] or "").strip()
        if not valid_mobile(phone):
            flash("A valid mobile number is not saved for this account. Ask the administrator to update it.","error")
            return page("Log in",LOGIN)
        cid,error=create_otp_challenge("login",user["email"],phone)
        if error:
            flash(error,"error"); return page("Log in",LOGIN)
        flash("Login OTPs sent to your registered email and mobile.")
        return redirect(url_for("verify_otp",challenge_id=cid))
    return page("Log in",LOGIN)


@app.route("/verify-otp",methods=["GET","POST"])
def verify_otp():
    cid=request.values.get("challenge_id","").strip()
    if not cid:
        flash("Verification session is missing. Start again.","error"); return redirect(url_for("login"))
    if request.method=="POST":
        e=request.form.get("email_otp","").strip(); m=request.form.get("sms_otp","").strip()
        if not re.fullmatch(r"\d{6}",e) or not re.fullmatch(r"\d{6}",m):
            flash("Enter both 6-digit OTPs.","error"); return redirect(url_for("verify_otp",challenge_id=cid))
        challenge,error=verify_otp_challenge(cid,e,m)
        if error:
            flash(error,"error"); return redirect(url_for("verify_otp",challenge_id=cid))
        payload=json.loads(challenge["payload"] or "{}")
        if challenge["purpose"]=="registration":
            try:
                with get_db() as db:
                    cur=db.execute("INSERT INTO users(name,email,password_hash,role,created_at,phone) VALUES(?,?,?,?,?,?)",
                        (payload["name"],challenge["email"],payload["password_hash"],payload["role"],now(),challenge["phone"]))
                    if payload["role"]=="pharmacy":
                        ph=payload["pharmacy"]
                        db.execute("INSERT INTO pharmacies(owner_id,name,address,city,phone,created_at) VALUES(?,?,?,?,?,?)",
                            (cur.lastrowid,ph["pharmacy_name"],ph["address"],ph["city"],ph["phone"],now()))
            except sqlite3.IntegrityError:
                flash("This email or mobile is already registered.","error"); return redirect(url_for("register"))
            flash("Email and mobile verified. Account created; please log in."); return redirect(url_for("login"))
        if challenge["purpose"]=="login":
            with get_db() as db:
                user=db.execute("SELECT * FROM users WHERE lower(email)=lower(?)",(challenge["email"],)).fetchone()
            if not user:
                flash("Account not found. Please log in again.","error"); return redirect(url_for("login"))
            session.clear()
            session["user"]={"id":user["id"],"name":user["name"],"email":user["email"],"role":user["role"],
                "premium_until":user["premium_until"] if "premium_until" in user.keys() else ""}
            flash("Welcome back, "+user["name"]+"!"); return redirect(url_for("dashboard"))
        if challenge["purpose"]=="forgot-password":
            with get_db() as db:
                user=db.execute("SELECT id FROM users WHERE email=? AND phone=?",(challenge["email"],challenge["phone"])).fetchone()
            if not user:
                flash("Account verification failed. Start again.","error"); return redirect(url_for("forgot_password"))
            session["password_reset_user_id"]=user["id"]; session["password_reset_verified_at"]=now()
            return redirect(url_for("reset_password"))
        flash("Unsupported verification request.","error"); return redirect(url_for("login"))
    with get_db() as db:
        row=db.execute("SELECT id,consumed FROM otp_challenges WHERE id=?",(cid,)).fetchone()
    if not row or row["consumed"]:
        flash("Verification session is invalid. Start again.","error"); return redirect(url_for("login"))
    return page("Verify OTP",OTP_VERIFY,challenge_id=cid)


@app.route("/forgot-password",methods=["GET","POST"])
def forgot_password():
    if request.method=="POST":
        email=request.form.get("email","").strip().lower(); phone=request.form.get("phone","").strip()
        if not valid_mobile(phone):
            flash("Enter a valid international mobile number.","error"); return page("Forgot password",FORGOT_PASSWORD)
        with get_db() as db:
            user=db.execute("SELECT email,phone FROM users WHERE lower(email)=lower(?) AND phone=?",(email,phone)).fetchone()
        if user:
            cid,error=create_otp_challenge("forgot-password",user["email"],user["phone"])
            if error:
                flash(error,"error"); return page("Forgot password",FORGOT_PASSWORD)
            flash("If the account details match, OTPs have been sent.")
            return redirect(url_for("verify_otp",challenge_id=cid))
        flash("If the account details match, OTPs have been sent.")
        return redirect(url_for("login"))
    return page("Forgot password",FORGOT_PASSWORD)


@app.route("/reset-password",methods=["GET","POST"])
def reset_password():
    uid=session.get("password_reset_user_id"); verified=session.get("password_reset_verified_at")
    if not uid or not verified:
        flash("Verify both OTPs before resetting your password.","error"); return redirect(url_for("forgot_password"))
    try:
        if (datetime.now().astimezone()-datetime.fromisoformat(verified)).total_seconds()>600:
            session.pop("password_reset_user_id",None); session.pop("password_reset_verified_at",None)
            flash("Password reset verification expired. Verify again.","error"); return redirect(url_for("forgot_password"))
    except ValueError:
        return redirect(url_for("forgot_password"))
    if request.method=="POST":
        password=request.form.get("password",""); confirm=request.form.get("confirm_password","")
        if len(password)<8 or len(password)>128:
            flash("Password must be 8–128 characters.","error"); return page("Reset password",RESET_PASSWORD)
        if password!=confirm:
            flash("Passwords do not match.","error"); return page("Reset password",RESET_PASSWORD)
        with get_db() as db:
            db.execute("UPDATE users SET password_hash=? WHERE id=?",(generate_password_hash(password),uid))
        session.pop("password_reset_user_id",None); session.pop("password_reset_verified_at",None)
        flash("Password reset successfully. Please log in."); return redirect(url_for("login"))
    return page("Reset password",RESET_PASSWORD)

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.")
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    role = current_user()["role"]
    if role == "customer":
        return redirect(url_for("customer_dashboard"))
    if role == "pharmacy":
        return redirect(url_for("pharmacy_dashboard"))
    return redirect(url_for("admin_dashboard"))

@app.route("/search")
def search():
    q = request.args.get("q", "").strip()
    city = request.args.get("city", "").strip()
    results = []
    if q:
        with get_db() as db:
            rows = db.execute("""
            SELECT i.id inventory_id,m.name medicine_name,m.ingredient,m.strength,m.form,m.category,
                   p.name pharmacy_name,p.address,p.city,p.phone,i.quantity,i.price,i.updated_at
            FROM inventory i JOIN medicines m ON m.id=i.medicine_id
            JOIN pharmacies p ON p.id=i.pharmacy_id
            WHERE (m.name LIKE ? OR m.ingredient LIKE ?) AND p.verified=1
              AND (?='' OR p.city LIKE ?)
            ORDER BY i.price ASC, CASE WHEN i.quantity>0 THEN 0 ELSE 1 END, i.updated_at DESC
            """, (f"%{q}%",f"%{q}%",city,f"%{city}%")).fetchall()
        for row in rows:
            item = dict(row)
            try:
                dt = datetime.fromisoformat(item["updated_at"])
                item["age_hours"] = max(0, (datetime.now().astimezone()-dt).total_seconds()/3600)
            except Exception:
                item["age_hours"] = 9999
            results.append(item)
    premium_active = bool(current_user() and current_user()["role"] == "customer" and current_user().get("premium_until") and current_user()["premium_until"] > now())
    return page("Find medicine", SEARCH, q=q, city=city, results=results, premium_active=premium_active)


@app.route("/premium", methods=["GET", "POST"])
@role_required("customer")
def premium():
    if request.method == "POST":
        until = (datetime.now().astimezone() + timedelta(days=30)).isoformat(timespec="seconds")
        with get_db() as db:
            db.execute("UPDATE users SET premium_until=? WHERE id=?", (until, current_user()["id"]))
        session["user"]["premium_until"] = until
        flash("Demo Premium activated for 30 days. No payment was collected.")
        return redirect(url_for("premium"))
    with get_db() as db:
        row = db.execute("SELECT premium_until FROM users WHERE id=?", (current_user()["id"],)).fetchone()
    until = row["premium_until"] or ""
    active = bool(until and until > now())
    return page("MediFind Premium", PREMIUM, active=active, until=until)

@app.route("/health-assistant", methods=["GET", "POST"])
@role_required("customer")
def health_assistant():
    answer = ""
    if request.method == "POST":
        symptoms = request.form.get("symptoms", "").strip()
        if not symptoms:
            flash("Please describe your symptoms.", "warning")
        else:
            low = symptoms.lower()
            emergency_terms = ["chest pain", "difficulty breathing", "can't breathe", "cannot breathe", "severe bleeding", "unconscious", "fainting", "stroke", "seizure", "suicidal", "overdose", "severe allergic", "face swelling"]
            if any(term in low for term in emergency_terms):
                answer = ("⚠️ Your description may include a warning sign. Please seek emergency medical help now or contact your local emergency number (112 in India). Do not wait for an online response. If possible, have someone stay with you.")
            else:
                answer = ("Thank you for describing what you are experiencing. I can provide general information, but symptoms alone are not enough to identify an illness safely.\n\n" 
                          "• Note when the symptoms began, how they have changed, and anything that makes them better or worse.\n"
                          "• Stay hydrated and rest if appropriate, and monitor for worsening symptoms.\n"
                          "• Contact a registered doctor or pharmacist for an assessment and for advice about suitable medicines. Do not start antibiotics or prescription medicines without a clinician's advice.\n"
                          "• Seek urgent care if symptoms become severe, rapidly worsen, or include breathing difficulty, chest pain, confusion, fainting or severe dehydration.\n\n"
                          "I will not recommend a specific medicine or dose because that requires an individual clinical assessment.")
    return page("Health information assistant", HEALTH_ASSISTANT, answer=answer)

@app.route("/customer")
@role_required("customer")
def customer_dashboard():
    uid = current_user()["id"]
    with get_db() as db:
        enquiries = db.execute("""SELECT e.*,p.name pharmacy_name,m.name medicine_name
            FROM enquiries e JOIN pharmacies p ON p.id=e.pharmacy_id
            JOIN medicines m ON m.id=e.medicine_id WHERE e.customer_id=?
            ORDER BY e.id DESC LIMIT 20""", (uid,)).fetchall()
        requests = db.execute("SELECT * FROM medicine_requests WHERE customer_id=? ORDER BY id DESC LIMIT 20",(uid,)).fetchall()
        ec = db.execute("SELECT COUNT(*) n FROM enquiries WHERE customer_id=?",(uid,)).fetchone()["n"]
        rc = db.execute("SELECT COUNT(*) n FROM medicine_requests WHERE customer_id=?",(uid,)).fetchone()["n"]
    return page("Customer dashboard", CUSTOMER, user=current_user(), enquiries=enquiries, requests=requests, enquiry_count=ec, request_count=rc, premium_active=bool(current_user().get("premium_until") and current_user()["premium_until"] > now()))

@app.route("/medicine-request", methods=["POST"])
@role_required("customer")
def medicine_request():
    name = request.form.get("medicine_name","").strip()
    if not name:
        flash("Medicine name is required.", "error")
        return redirect(url_for("search"))
    with get_db() as db:
        db.execute("""INSERT INTO medicine_requests(customer_id,medicine_name,strength,city,notes,created_at)
                      VALUES(?,?,?,?,?,?)""",
                   (current_user()["id"],name,request.form.get("strength","").strip(),
                    request.form.get("request_city","").strip(),request.form.get("notes","").strip(),now()))
    flash("Your medicine request has been submitted.")
    return redirect(url_for("customer_dashboard"))

@app.route("/enquiry/<int:inventory_id>", methods=["POST"])
@role_required("customer")
def enquiry(inventory_id):
    with get_db() as db:
        item = db.execute("""SELECT i.*,p.verified FROM inventory i JOIN pharmacies p ON p.id=i.pharmacy_id WHERE i.id=?""",(inventory_id,)).fetchone()
        if not item or not item["verified"]:
            abort(404)
        db.execute("""INSERT INTO enquiries(customer_id,pharmacy_id,medicine_id,message,created_at)
                      VALUES(?,?,?,?,?)""",
                   (current_user()["id"],item["pharmacy_id"],item["medicine_id"],
                    ("[PREMIUM PRIORITY] Please confirm current stock availability and listed price." if (current_user().get("premium_until") and current_user()["premium_until"] > now()) else "Please confirm current stock availability and listed price."),now()))
    flash("Enquiry sent to the pharmacy.")
    return redirect(url_for("customer_dashboard"))

@app.route("/pharmacy")
@role_required("pharmacy")
def pharmacy_dashboard():
    return redirect(url_for("inventory"))

@app.route("/inventory")
@role_required("pharmacy")
def inventory():
    uid = current_user()["id"]
    with get_db() as db:
        p = db.execute("SELECT * FROM pharmacies WHERE owner_id=?",(uid,)).fetchone()
        if not p:
            abort(404)
        items = db.execute("""SELECT i.*,m.name,m.strength,m.form FROM inventory i
                              JOIN medicines m ON m.id=i.medicine_id WHERE i.pharmacy_id=?
                              ORDER BY m.name""",(p["id"],)).fetchall()
        low = sum(1 for i in items if i["quantity"] <= 5)
        pending = db.execute("SELECT COUNT(*) n FROM enquiries WHERE pharmacy_id=? AND status='Pending'",(p["id"],)).fetchone()["n"]
    return page("Pharmacy inventory", PHARMACY, pharmacy=p, inventory=items, low_stock=low, pending=pending)

@app.route("/inventory/save", methods=["POST"])
@role_required("pharmacy")
def save_inventory():
    name = request.form.get("name","").strip()
    ingredient = request.form.get("ingredient","").strip()
    strength = request.form.get("strength","").strip()
    form = request.form.get("form","").strip()
    category = request.form.get("category","").strip()
    try:
        quantity = int(request.form.get("quantity",""))
        price = float(request.form.get("price",""))
    except ValueError:
        flash("Enter a valid quantity and price.", "error")
        return redirect(url_for("inventory"))
    if not name or not strength or not form or quantity < 0 or price <= 0:
        flash("Complete all required fields. Quantity cannot be negative and price must be positive.", "error")
        return redirect(url_for("inventory"))
    with get_db() as db:
        p = db.execute("SELECT * FROM pharmacies WHERE owner_id=?",(current_user()["id"],)).fetchone()
        med = db.execute("SELECT * FROM medicines WHERE lower(name)=lower(?) AND lower(strength)=lower(?) AND lower(form)=lower(?)",(name,strength,form)).fetchone()
        if med:
            med_id = med["id"]
            db.execute("UPDATE medicines SET ingredient=?,category=? WHERE id=?",(ingredient,category,med_id))
        else:
            cur = db.execute("INSERT INTO medicines(name,ingredient,strength,form,category) VALUES(?,?,?,?,?)",(name,ingredient,strength,form,category))
            med_id = cur.lastrowid
        old = db.execute("SELECT * FROM inventory WHERE pharmacy_id=? AND medicine_id=?",(p["id"],med_id)).fetchone()
        if old:
            old_qty = old["quantity"]
            db.execute("UPDATE inventory SET quantity=?,price=?,updated_at=? WHERE id=?",(quantity,price,now(),old["id"]))
            inv_id = old["id"]
        else:
            old_qty = 0
            cur = db.execute("INSERT INTO inventory(pharmacy_id,medicine_id,quantity,price,updated_at) VALUES(?,?,?,?,?)",(p["id"],med_id,quantity,price,now()))
            inv_id = cur.lastrowid
        db.execute("INSERT INTO stock_history(inventory_id,old_quantity,new_quantity,updated_at) VALUES(?,?,?,?)",(inv_id,old_qty,quantity,now()))
    flash("Inventory saved successfully.")
    return redirect(url_for("inventory"))

@app.route("/pharmacy/enquiries")
@role_required("pharmacy")
def pharmacy_enquiries():
    with get_db() as db:
        p = db.execute("SELECT id FROM pharmacies WHERE owner_id=?",(current_user()["id"],)).fetchone()
        rows = db.execute("""SELECT e.*,u.name customer_name,m.name medicine_name,m.strength
            FROM enquiries e JOIN users u ON u.id=e.customer_id JOIN medicines m ON m.id=e.medicine_id
            WHERE e.pharmacy_id=? ORDER BY e.id DESC""",(p["id"],)).fetchall()
    return page("Customer enquiries", ENQUIRIES, enquiries=rows)

@app.route("/pharmacy/enquiries/<int:enquiry_id>/respond", methods=["POST"])
@role_required("pharmacy")
def respond_enquiry(enquiry_id):
    response = request.form.get("response","").strip()
    if not response:
        flash("Response cannot be empty.", "error")
        return redirect(url_for("pharmacy_enquiries"))
    with get_db() as db:
        p = db.execute("SELECT id FROM pharmacies WHERE owner_id=?",(current_user()["id"],)).fetchone()
        cur = db.execute("""UPDATE enquiries SET response=?,status='Responded',responded_at=?
                            WHERE id=? AND pharmacy_id=?""",(response,now(),enquiry_id,p["id"]))
        if cur.rowcount == 0:
            abort(404)
    flash("Response sent to customer.")
    return redirect(url_for("pharmacy_enquiries"))

@app.route("/admin")
@role_required("admin")
def admin_dashboard():
    with get_db() as db:
        pharmacies = db.execute("""SELECT p.*,u.email FROM pharmacies p JOIN users u ON u.id=p.owner_id ORDER BY p.id DESC""").fetchall()
        users = db.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
        listings = db.execute("SELECT COUNT(*) n FROM inventory").fetchone()["n"]
    return page("Admin dashboard", ADMIN, pharmacies=pharmacies, users=users, listings=listings)

@app.route("/admin/verify/<int:pharmacy_id>", methods=["POST"])
@role_required("admin")
def verify_pharmacy(pharmacy_id):
    with get_db() as db:
        cur = db.execute("UPDATE pharmacies SET verified=1 WHERE id=?",(pharmacy_id,))
        if cur.rowcount == 0:
            abort(404)
    flash("Pharmacy verified. Its listings can now appear in customer search.")
    return redirect(url_for("admin_dashboard"))

@app.errorhandler(403)
def forbidden(_):
    return page("Access denied", "<div class='card empty'><div class='empty-icon'>🔒</div><h2>Access denied</h2><p>Your account does not have permission to view this page.</p><a class='btn' href='/dashboard'>Back to dashboard</a></div>"), 403

@app.errorhandler(404)
def not_found(_):
    return page("Not found", "<div class='card empty'><div class='empty-icon'>🔎</div><h2>Page not found</h2><p>The page or record could not be found.</p><a class='btn' href='/'>Go home</a></div>"), 404

@app.errorhandler(413)
def too_large(_):
    return page("File too large", "<div class='card empty'><h2>Upload too large</h2><p>Maximum request size is 5 MB.</p></div>"), 413

def create_admin():
    email = input("Admin email: ").strip().lower()
    password = input("Admin password (minimum 12 characters): ")
    name = input("Admin name: ").strip() or "MediFind Administrator"
    phone = input("Admin mobile number with country code (+919876543210): ").strip()
    if len(password) < 12:
        print("Password must be at least 12 characters.")
        return
    try:
        with get_db() as db:
            if not valid_mobile(phone):
                print("Enter a valid international mobile number.")
                return
            db.execute("INSERT INTO users(name,email,password_hash,role,created_at,phone) VALUES(?,?,?,?,?,?)",
                       (name,email,generate_password_hash(password),"admin",now(),phone))
        print("Admin account created. Start the app with: python app.py")
    except sqlite3.IntegrityError:
        print("That email is already registered.")

if __name__ == "__main__":
    init_db()
    if len(sys.argv) > 1 and sys.argv[1] == "--create-admin":
        create_admin()
    else:
        app.run(host="127.0.0.1", port=5000, debug=False)
 
