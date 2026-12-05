"""
=============================================================================
SecureSync – Multi Detection System
Script: app.py
Description: Production-Ready Flask Web Application & REST API backend.
             Hosts the cybersecurity dashboard, manages multi-modal detection
             (Text, Image, Audio, Video), session scanning, user isolation,
             brute-force defense, zero-trust link defanging, and PDF reporting.
=============================================================================
"""

import os
import io
import re
import json
import time
import hmac
import secrets
import html
from datetime import datetime, timedelta, timezone
from functools import wraps
from collections import defaultdict

from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    session,
    redirect,
    url_for,
    flash,
    abort,
    send_file
)
import gc
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

from predict import analyze_message, METRICS_PATH
from multimodal_detector import (
    get_image_detector,
    get_audio_detector,
    get_video_detector,
    validate_image_file,
    validate_audio_file,
    validate_video_file
)
from report_generator import generate_pdf_report
from safe_link_inspector import inspect_single_link, extract_and_inspect_all_urls, defang_url
from evidence_timeline import build_evidence_timeline
from explainable_risk import evaluate_explainable_risk
from database import (
    init_db,
    authenticate_user,
    register_user,
    get_user_by_id,
    save_scan,
    get_user_scans,
    get_scan_by_id,
    change_user_password,
    delete_user_account,
    create_password_reset_token,
    verify_and_use_reset_token,
    get_user_stats,
    validate_email,
    clear_user_scans,
    delete_user_scan,
    delete_user_scans_by_modality,
    export_user_data,
    get_user_privacy_settings,
    update_user_privacy_settings,
    update_user_profile,
    get_user_plan_usage,
    # OTP security functions
    generate_and_store_otp,
    verify_otp,
    can_resend_otp,
    mark_email_verified,
    get_email_verified,
    get_user_by_email,
    OTP_EXPIRY_SECONDS,
    OTP_RESEND_COOLDOWN,
)

app = Flask(__name__, template_folder='templates', static_folder='static')

# Reverse Proxy configuration (for Cloudflare Tunnel, Render, Railway, AWS ALB, Nginx)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# Secret key for cryptographically signed session cookies
app.secret_key = os.environ.get('SECRET_KEY', 'securesync_cyber_defense_secret_key_8849201948')

# Security Session Cookie & Cache Configuration
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('SECURE_COOKIES', 'False').lower() in ('true', '1') or os.environ.get('RENDER') is not None,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=105 * 1024 * 1024,  # 105 MB ceiling to safely accommodate 100 MB file payloads + multipart headers
    SEND_FILE_MAX_AGE_DEFAULT=0,
    TEMPLATES_AUTO_RELOAD=True
)

# Initialize database schema permanently (never wiping on startup)
init_db()

# -----------------------------------------------------------------------------
# Rate Limiting & Brute Force Defense
# -----------------------------------------------------------------------------
FAILED_LOGINS = defaultdict(list)
SCAN_RATE_LIMITS = defaultdict(list)
# OTP resend rate-limit (in-memory, per user_id)
OTP_RESEND_TRACKER = defaultdict(list)

def get_client_ip() -> str:
    """Extracts client IP safely honoring proxy headers."""
    forwarded = request.headers.get('X-Forwarded-For')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr or '127.0.0.1'

def is_login_rate_limited(identifier: str, ip: str) -> bool:
    """Allows max 5 failed login attempts in 15 minutes per IP or user."""
    now = time.time()
    for key in (ip, identifier.lower()):
        FAILED_LOGINS[key] = [t for t in FAILED_LOGINS[key] if now - t < 900]
        if len(FAILED_LOGINS[key]) >= 5:
            return True
    return False

def record_failed_login(identifier: str, ip: str):
    """Logs a failed authentication attempt."""
    now = time.time()
    FAILED_LOGINS[ip].append(now)
    FAILED_LOGINS[identifier.lower()].append(now)

def clear_failed_logins(identifier: str, ip: str):
    """Resets failed login tracker upon successful authentication."""
    FAILED_LOGINS.pop(ip, None)
    FAILED_LOGINS.pop(identifier.lower(), None)

def is_scan_rate_limited(user_id: int) -> bool:
    """Allows max 45 scans per minute per user."""
    now = time.time()
    SCAN_RATE_LIMITS[user_id] = [t for t in SCAN_RATE_LIMITS[user_id] if now - t < 60]
    if len(SCAN_RATE_LIMITS[user_id]) >= 45:
        return True
    SCAN_RATE_LIMITS[user_id].append(now)
    return False

# -----------------------------------------------------------------------------
# Session-Bound CSRF Protection (All State-Changing Forms & APIs)
# -----------------------------------------------------------------------------
def get_csrf_token() -> str:
    """Returns or mints a per-session cryptographically random CSRF token."""
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


@app.context_processor
def inject_csrf_token():
    return dict(csrf_token=get_csrf_token)


@app.before_request
def enforce_csrf_protection():
    """Enforces session-bound CSRF validation on all state-changing HTTP methods."""
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return None
    if app.config.get('WTF_CSRF_ENABLED', True) is False or app.config.get('CSRF_ENABLED', True) is False:
        return None

    session_token = session.get('_csrf_token')
    submitted_token = (
        request.headers.get('X-CSRF-Token')
        or request.headers.get('X-CSRFToken')
        or request.form.get('csrf_token')
    )
    if not submitted_token and request.is_json:
        json_body = request.get_json(silent=True)
        if isinstance(json_body, dict):
            submitted_token = json_body.get('csrf_token')

    if not session_token or not submitted_token or not hmac.compare_digest(str(session_token), str(submitted_token)):
        if request.path.startswith('/api/') or request.is_json:
            return jsonify({
                "status": "error",
                "message": "CSRF token missing or invalid. Please refresh the page and try again."
            }), 403
        flash("Security verification failed (invalid or expired CSRF token). Please try again.", "danger")
        return render_template('errors/403.html'), 403


# -----------------------------------------------------------------------------
# Authentication & Authorization Decorator & Session Validator
# -----------------------------------------------------------------------------
@app.before_request
def validate_session_user():
    """
    Validates that any user ID stored in the session exists in the active database.
    If the database was migrated (e.g. SQLite to Neon PostgreSQL) or the user was deleted,
    this automatically clears the invalid session and redirects to login rather than
    causing database constraint errors.
    """
    user_id = session.get('user_id')
    if user_id is not None:
        user = get_user_by_id(user_id)
        if not user:
            session.clear()
            public_endpoints = {
                'static', 'login', 'register', 'home', 'health', 'privacy', 'terms',
                'forgot_password', 'reset_password', 'get_samples', 'get_metrics',
                'verify_email', 'login_challenge', 'api_otp_resend', None
            }
            if request.endpoint not in public_endpoints:
                if request.path.startswith('/api/'):
                    return jsonify({
                        "status": "error",
                        "message": "Your session has expired or the user account was not found. Please log in again."
                    }), 401
                flash("Your previous session is no longer valid. Please sign in or create an account.", "warning")
                return redirect(url_for('login'))


# ---------------------------------------------------------------------------
# Suspicious Login / New-Device Detection
# ---------------------------------------------------------------------------
def _mask_email(email: str) -> str:
    """Returns a masked email like a***@g***.com for display."""
    try:
        local, domain = email.split('@', 1)
        parts = domain.split('.', 1)
        masked_local = local[0] + '***' if len(local) > 1 else '***'
        masked_domain = parts[0][0] + '***' if len(parts[0]) > 1 else '***'
        tld = ('.' + parts[1]) if len(parts) > 1 else ''
        return f"{masked_local}@{masked_domain}{tld}"
    except Exception:
        return '***@***.***'


def _get_device_fingerprint() -> str:
    """Creates a lightweight device fingerprint from IP + User-Agent."""
    ip = get_client_ip()
    ua = request.headers.get('User-Agent', '')
    raw = f"{ip}|{ua}"
    import hashlib
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _is_suspicious_login(user_id: int) -> bool:
    """
    Returns True when the login appears to be from a device/location not
    seen in the current session history. For this implementation we check
    whether the fingerprint is stored in the session (changes on new devices
    or browsers). Production upgrade: persist known fingerprints per user.
    """
    fp = _get_device_fingerprint()
    known = session.get('known_fingerprints', [])
    return fp not in known


def _record_known_device():
    """Records current device fingerprint as trusted in the session."""
    fp = _get_device_fingerprint()
    known = session.get('known_fingerprints', [])
    if fp not in known:
        known.append(fp)
    session['known_fingerprints'] = known


def login_required(f):
    """Enforces strict authentication for protected routes."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_id = session.get('user_id')
        if not user_id:
            if request.path.startswith('/api/'):
                return jsonify({"status": "error", "message": "Authentication required. Please log in."}), 401
            flash("Authentication required to access the SecureSync portal.", "warning")
            return redirect(url_for('login'))

        # Verify that the authenticated user actually exists in the active database
        user = get_user_by_id(user_id)
        if not user:
            session.clear()
            if request.path.startswith('/api/'):
                return jsonify({"status": "error", "message": "Session expired or user account not found. Please log in again."}), 401
            flash("Your session has expired. Please sign in again.", "warning")
            return redirect(url_for('login'))

        # Block access if OTP challenge is pending (suspicious login detected)
        if session.get('otp_challenge_pending') and request.endpoint not in (
            'login_challenge', 'login_challenge_verify', 'api_otp_resend', 'logout'
        ):
            return redirect(url_for('login_challenge'))

        return f(*args, **kwargs)
    return decorated_function

# -----------------------------------------------------------------------------
# In-Memory Statistics & Metrics Baseline
# -----------------------------------------------------------------------------
stats = {
    "total_scanned": 0,
    "suspicious_count": 0,
    "legitimate_count": 0,
    "model_accuracy": 95.65
}

if os.path.exists(METRICS_PATH):
    try:
        with open(METRICS_PATH, 'r') as f:
            metrics_data = json.load(f)
            stats["model_accuracy"] = metrics_data.get("accuracy", 95.65)
    except Exception as e:
        app.logger.warning(f"Could not load metrics from {METRICS_PATH}: {e}")

# Preset verification samples for immediate testing
PRESET_SAMPLES = [
    {
        "id": "bank_phish",
        "category": "Bank Phishing",
        "label": "Scam",
        "title": "Urgent Bank Restriction",
        "message": "Dear customer, your Chase bank account has been temporarily restricted due to suspicious login attempts. Verify your identity immediately at http://bit.ly/chase-verify-now to avoid permanent closure."
    },
    {
        "id": "wa_family",
        "category": "Family Impersonation Scam",
        "label": "Scam",
        "title": "Hi Mom Fake Emergency",
        "message": "Hi Mom, my phone fell in the water and this is my temporary number. My bank app is not working and I urgently need $450 to pay for car towing. Can you send it via Zelle right now?"
    },
    {
        "id": "fake_lottery",
        "category": "Prize Fraud",
        "label": "Scam",
        "title": "$50,000 Walmart Voucher",
        "message": "CONGRATULATIONS! You have been selected as the official winner of a $50,000 Walmart cash gift card. Claim your exclusive prize code at http://win-walmart-voucher.com before midnight!"
    },
    {
        "id": "package_fraud",
        "category": "Delivery Scam",
        "label": "Scam",
        "title": "USPS Address Incomplete",
        "message": "USPS Delivery Notification: Package #US-992019 could not be delivered due to incomplete street address. Update your address and pay $1.49 redelivery fee at http://tinyurl.com/usps-track-fail"
    },
    {
        "id": "arrest_threat",
        "category": "Intimidation",
        "label": "Scam",
        "title": "IRS Arrest Warrant Notice",
        "message": "INTERNAL REVENUE SERVICE: A formal lawsuit has been registered under your Social Security Number. Call our legal division immediately at 1-888-555-0199 or local sheriff will execute arrest warrant."
    },
    {
        "id": "real_otp",
        "category": "Legitimate 2FA",
        "label": "Legitimate",
        "title": "Chase Bank Verification Code",
        "message": "Your Chase verification code is 492019. Valid for 10 minutes. Chase will never call or text you asking for this code. Do not share it with anyone."
    },
    {
        "id": "real_chat",
        "category": "Personal Chat",
        "label": "Legitimate",
        "title": "Lunch Discussion",
        "message": "Hey, are we still meeting for lunch at 12:30 today? I'm heading towards the campus dining hall now."
    },
    {
        "id": "real_bank",
        "category": "Bank Notification",
        "label": "Legitimate",
        "title": "Normal Debit Card Charge",
        "message": "Bank of America: A purchase of $18.42 was made at Starbucks with your debit card ending in 4102. If authorized, no action is needed."
    }
]

# -----------------------------------------------------------------------------
# Public & Authentication Routes
# -----------------------------------------------------------------------------
@app.route('/')
def home():
    """Public SaaS homepage."""
    if 'user_id' in session:
        if get_user_by_id(session['user_id']):
            return redirect(url_for('dashboard'))
        session.clear()
    return render_template('home.html')


@app.route('/privacy')
def privacy():
    """Privacy Policy explaining file processing, storage, and deletion."""
    return render_template('privacy.html')


@app.route('/terms')
def terms():
    """Terms of Service and acceptable use policy."""
    return render_template('terms.html')


@app.route('/verify', methods=['GET'])
def verify_page():
    """
    Public verification gateway for SecureSync Trust Passports and Forensic Reports.
    Verifies server-side HMAC-SHA256 digital signatures without exposing private user messages.
    Supports ?scan_id=...&sig=... query parameters or interactive verification lookup.
    """
    scan_id = request.args.get('scan_id', '').strip()
    signature = (request.args.get('sig') or request.args.get('signature') or '').strip()

    verification_result = None
    if scan_id and signature:
        from trust_passport import verify_passport_authenticity
        verification_result = verify_passport_authenticity(scan_id, signature)

    return render_template(
        'verify.html',
        scan_id=scan_id,
        signature=signature,
        result=verification_result
    )


@app.route('/api/verify-passport', methods=['GET', 'POST'])
def api_verify_passport():
    """
    API endpoint for automated server-side verification of a SecureSync Trust Passport.
    Accepts GET query params ?scan_id=...&sig=... or POST JSON/form with scan_id and signature.
    Returns cryptographic integrity and verification report.
    """
    scan_id = ""
    signature = ""

    if request.method == 'POST':
        data = request.get_json(silent=True) or request.form
        scan_id = (data.get('scan_id') or '').strip()
        signature = (data.get('signature') or data.get('sig') or '').strip()
        passport_payload = data.get('passport')
        if passport_payload and isinstance(passport_payload, dict):
            from trust_passport import verify_standalone_passport
            res = verify_standalone_passport(passport_payload)
            return jsonify({"status": "success", "verification": res})
    else:
        scan_id = request.args.get('scan_id', '').strip()
        signature = (request.args.get('sig') or request.args.get('signature') or '').strip()

    if not scan_id or not signature:
        return jsonify({
            "status": "error",
            "message": "Both 'scan_id' and 'signature' (or 'sig') parameters are required."
        }), 400

    from trust_passport import verify_passport_authenticity
    result = verify_passport_authenticity(scan_id, signature)
    return jsonify({
        "status": "success",
        "verification": result
    })


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Analyst authentication gateway (Username or Email)."""
    if 'user_id' in session:
        if get_user_by_id(session['user_id']):
            return redirect(url_for('dashboard'))
        session.clear()

    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip() or request.form.get('username', '').strip()
        password = request.form.get('password', '')
        client_ip = get_client_ip()

        if not identifier or not password:
            flash("Please enter both your username/email and password.", "danger")
            return render_template('login.html')

        if is_login_rate_limited(identifier, client_ip):
            flash("Security lock: Too many failed login attempts. Please wait 15 minutes before trying again.", "danger")
            return render_template('login.html'), 429

        user = authenticate_user(identifier, password)
        if user:
            clear_failed_logins(identifier, client_ip)
            # Regenerate session to prevent session fixation attacks
            session.clear()
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['email'] = user.get('email', '')
            session['full_name'] = user.get('full_name') or user['username']
            session['role'] = user.get('role', 'Security Analyst')
            session.permanent = True

            # Suspicious login detection: challenge if device fingerprint is unfamiliar
            smtp_configured = bool(os.environ.get('SMTP_HOST'))
            if smtp_configured and _is_suspicious_login(user['id']):
                # Generate OTP and email it
                otp_code = generate_and_store_otp(user['id'], 'login_challenge')
                if otp_code:
                    send_otp_email(user.get('email', ''), user['username'], otp_code, 'login_challenge')
                    send_security_notification(user.get('email', ''), user['username'], 'suspicious_login')
                # Store pending challenge in session; block dashboard access until verified
                session['otp_challenge_pending'] = True
                session['otp_challenge_purpose'] = 'login_challenge'
                return redirect(url_for('login_challenge'))
            else:
                # Trusted device or SMTP not configured – grant access directly
                _record_known_device()
                flash(f"Welcome back, {user['username']}! Secure threat console active.", "success")
                return redirect(url_for('dashboard'))
        else:
            record_failed_login(identifier, client_ip)
            flash("Invalid username/email or password. Please try again.", "danger")

    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    """User account registration with salted PBKDF2 hashing."""
    if 'user_id' in session:
        if get_user_by_id(session['user_id']):
            return redirect(url_for('dashboard'))
        session.clear()

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Validations
        if not username or not email or not password or not confirm_password:
            flash("All fields (Username, Email, Password, Confirm Password) are required.", "danger")
            return render_template('register.html')

        if len(username) < 3:
            flash("Username must be at least 3 characters long.", "danger")
            return render_template('register.html')

        if not re.match(r'^[a-zA-Z0-9_.-]+$', username):
            flash("Username can only contain alphanumeric characters, underscores, hyphens, and dots.", "danger")
            return render_template('register.html')

        if not validate_email(email):
            flash("Please enter a valid email address.", "danger")
            return render_template('register.html')

        if len(password) < 6:
            flash("Password must be at least 6 characters long.", "danger")
            return render_template('register.html')

        if password != confirm_password:
            flash("Passwords do not match. Please verify your input.", "danger")
            return render_template('register.html')

        reg_result = register_user(username, email, password)
        if reg_result['success']:
            new_user_id = reg_result['user_id']
            # Send email verification OTP if SMTP is configured
            smtp_configured = bool(os.environ.get('SMTP_HOST'))
            if smtp_configured:
                otp_code = generate_and_store_otp(new_user_id, 'email_verify')
                if otp_code:
                    send_otp_email(email, username, otp_code, 'email_verify')
                    # Pre-fill session for the OTP verification page
                    session['pending_verify_user_id'] = new_user_id
                    session['pending_verify_email'] = email
                    session['pending_verify_username'] = username
                    flash(
                        "Account created! Please check your email for a 6-digit verification code.",
                        "success"
                    )
                    return redirect(url_for('verify_email'))
            # SMTP not configured: skip verification, go straight to login
            flash(reg_result['message'], "success")
            return redirect(url_for('login'))
        else:
            flash(reg_result['message'], "danger")

    return render_template('register.html')


# -----------------------------------------------------------------------------
# Email Verification (after registration)
# -----------------------------------------------------------------------------
@app.route('/verify-email', methods=['GET', 'POST'])
def verify_email():
    """6-digit OTP verification screen shown after registration."""
    # Already fully logged in – skip
    if session.get('user_id') and not session.get('pending_verify_user_id'):
        return redirect(url_for('dashboard'))

    user_id = session.get('pending_verify_user_id')
    email = session.get('pending_verify_email', '')
    username = session.get('pending_verify_username', 'User')

    if not user_id:
        flash("Session expired. Please register again.", "warning")
        return redirect(url_for('register'))

    # Allow, can_resend_otp cooldown check
    can_resend, seconds_remaining = can_resend_otp(user_id, 'email_verify')
    masked = _mask_email(email)

    if request.method == 'POST':
        action = request.form.get('action', 'verify')
        if action == 'resend':
            if can_resend:
                otp_code = generate_and_store_otp(user_id, 'email_verify')
                if otp_code:
                    send_otp_email(email, username, otp_code, 'email_verify')
                    flash("A new verification code has been sent to your email.", "info")
                else:
                    flash("Failed to generate code. Please try again.", "danger")
            else:
                flash(f"Please wait {seconds_remaining}s before requesting a new code.", "warning")
            return redirect(url_for('verify_email'))

        # Verification
        raw_otp = ''.join([
            request.form.get(f'otp_{i}', '') for i in range(1, 7)
        ]).strip()
        if not raw_otp:
            raw_otp = request.form.get('otp_full', '').strip()

        result = verify_otp(user_id, 'email_verify', raw_otp)
        if result['success']:
            mark_email_verified(user_id)
            # Clear pending state, log user in
            user = get_user_by_id(user_id)
            session.pop('pending_verify_user_id', None)
            session.pop('pending_verify_email', None)
            session.pop('pending_verify_username', None)
            session['user_id'] = user_id
            session['username'] = user['username']
            session['email'] = email
            session['full_name'] = user.get('full_name') or user['username']
            session['role'] = user.get('role', 'Security Analyst')
            session.permanent = True
            _record_known_device()
            flash("✅ Email verified! Welcome to SecureSync.", "success")
            return redirect(url_for('dashboard'))
        else:
            flash(result['message'], "danger")

    can_resend, seconds_remaining = can_resend_otp(user_id, 'email_verify')
    return render_template(
        'verify_email.html',
        masked_email=masked,
        can_resend=can_resend,
        resend_cooldown=seconds_remaining,
        expiry_seconds=OTP_EXPIRY_SECONDS,
        purpose='email_verify'
    )


# -----------------------------------------------------------------------------
# Suspicious Login OTP Challenge
# -----------------------------------------------------------------------------
@app.route('/login-challenge', methods=['GET', 'POST'])
def login_challenge():
    """OTP challenge screen shown when a suspicious/new-device login is detected."""
    user_id = session.get('user_id')
    if not user_id:
        return redirect(url_for('login'))
    if not session.get('otp_challenge_pending'):
        return redirect(url_for('dashboard'))

    user = get_user_by_id(user_id)
    if not user:
        session.clear()
        return redirect(url_for('login'))

    email = user.get('email', '')
    username = user.get('username', 'User')
    masked = _mask_email(email)
    can_resend, seconds_remaining = can_resend_otp(user_id, 'login_challenge')

    if request.method == 'POST':
        action = request.form.get('action', 'verify')
        if action == 'resend':
            if can_resend:
                otp_code = generate_and_store_otp(user_id, 'login_challenge')
                if otp_code:
                    send_otp_email(email, username, otp_code, 'login_challenge')
                    flash("A new security code has been sent to your email.", "info")
                else:
                    flash("Could not send code. Please try again shortly.", "danger")
            else:
                flash(f"Please wait {seconds_remaining}s before requesting a new code.", "warning")
            return redirect(url_for('login_challenge'))

        raw_otp = ''.join([
            request.form.get(f'otp_{i}', '') for i in range(1, 7)
        ]).strip()
        if not raw_otp:
            raw_otp = request.form.get('otp_full', '').strip()

        result = verify_otp(user_id, 'login_challenge', raw_otp)
        if result['success']:
            session.pop('otp_challenge_pending', None)
            session.pop('otp_challenge_purpose', None)
            _record_known_device()
            send_security_notification(email, username, 'login_verified')
            flash(f"✅ Identity verified! Welcome back, {username}.", "success")
            return redirect(url_for('dashboard'))
        else:
            flash(result['message'], "danger")

    can_resend, seconds_remaining = can_resend_otp(user_id, 'login_challenge')
    return render_template(
        'verify_email.html',
        masked_email=masked,
        can_resend=can_resend,
        resend_cooldown=seconds_remaining,
        expiry_seconds=OTP_EXPIRY_SECONDS,
        purpose='login_challenge'
    )


# OTP resend API (AJAX)
@app.route('/api/otp/resend', methods=['POST'])
def api_otp_resend():
    """Resend OTP via AJAX. Works for both email_verify and login_challenge flows."""
    user_id = session.get('user_id') or session.get('pending_verify_user_id')
    if not user_id:
        return jsonify({'status': 'error', 'message': 'Session expired.'}), 401

    purpose = request.json.get('purpose', 'email_verify') if request.is_json else request.form.get('purpose', 'email_verify')
    if purpose not in ('email_verify', 'login_challenge', 'password_reset_otp'):
        return jsonify({'status': 'error', 'message': 'Invalid purpose.'}), 400

    can_resend, secs = can_resend_otp(user_id, purpose)
    if not can_resend:
        return jsonify({'status': 'cooldown', 'seconds_remaining': secs,
                        'message': f'Please wait {secs}s before resending.'}), 429

    user = get_user_by_id(user_id)
    if not user:
        return jsonify({'status': 'error', 'message': 'User not found.'}), 404

    otp_code = generate_and_store_otp(user_id, purpose)
    if otp_code:
        send_otp_email(user['email'], user['username'], otp_code, purpose)
        return jsonify({'status': 'success', 'message': 'New code sent.', 'cooldown': OTP_RESEND_COOLDOWN})
    return jsonify({'status': 'error', 'message': 'Failed to generate code.'}), 500


@app.route('/logout', methods=['GET', 'POST'])
def logout():
    """Terminates session securely (supports both GET and POST for CSRF-safe logout)."""
    username = session.get('username', '')
    session.clear()
    if username:
        flash(f"{username} has been signed out securely.", "info")
    else:
        flash("You have been signed out of the SecureSync console.", "info")
    return redirect(url_for('login'))


# -----------------------------------------------------------------------------
# Protected Dashboard & History Routes
# -----------------------------------------------------------------------------
@app.route('/dashboard')
@login_required
def dashboard():
    """Renders main cybersecurity console with authenticated user context."""
    user = get_user_by_id(session.get('user_id'))
    if not user:
        session.clear()
        flash("Your session has expired. Please sign in again.", "warning")
        return redirect(url_for('login'))

    current_user = {
        "id": user['id'],
        "username": user['username'],
        "email": user.get('email', ''),
        "full_name": user.get('full_name') or user['username'],
        "role": user.get('role', 'Security Analyst')
    }
    return render_template('dashboard.html', current_user=current_user)


@app.route('/analyze')
@login_required
def analyze():
    """Direct route alias for the message analyzer."""
    return redirect(url_for('dashboard'))


@app.route('/history')
@login_required
def history():
    """Direct route alias for viewing scan history."""
    return redirect(url_for('dashboard'))


@app.route('/account', methods=['GET'])
@login_required
def account():
    """User account management, subscription usage, and security settings page."""
    current_user = get_user_by_id(session['user_id'])
    privacy_settings = get_user_privacy_settings(session['user_id'])
    user_stats = get_user_stats(session['user_id'])
    plan_usage = get_user_plan_usage(session['user_id'])
    return render_template(
        'account.html',
        current_user=current_user,
        privacy_settings=privacy_settings,
        user_stats=user_stats,
        plan_usage=plan_usage
    )


@app.route('/privacy-control', methods=['GET'])
@login_required
def privacy_control():
    """Dedicated Privacy Control Centre: Data collection disclosure, retention, and granular deletion."""
    current_user = get_user_by_id(session['user_id'])
    privacy_settings = get_user_privacy_settings(session['user_id'])
    user_stats = get_user_stats(session['user_id'])
    plan_usage = get_user_plan_usage(session['user_id'])
    return render_template(
        'privacy_control.html',
        current_user=current_user,
        privacy_settings=privacy_settings,
        user_stats=user_stats,
        plan_usage=plan_usage
    )


@app.route('/account/delete-modality', methods=['POST'])
@login_required
def delete_modality_history():
    """Purges historical scans for a specific modality belonging strictly to the current user."""
    modality = (request.form.get('modality') or '').strip().lower()
    if modality not in ('text', 'image', 'audio', 'video', 'document'):
        flash("Invalid modality specified for deletion.", "danger")
        return redirect(url_for('privacy_control'))

    deleted_count = delete_user_scans_by_modality(session['user_id'], modality)
    flash(f"Successfully deleted {deleted_count} {modality.title()} scan records from your audit history.", "success")
    return redirect(url_for('privacy_control'))


@app.route('/account/update-profile', methods=['POST'])
@login_required
def update_profile():
    """Updates user display name and analyst role."""
    full_name = request.form.get('full_name', '').strip()
    role = request.form.get('role', '').strip()
    res = update_user_profile(session['user_id'], full_name=full_name, role=role)
    if res['success']:
        session['full_name'] = res['full_name']
        session['role'] = res['role']
        flash("Analyst profile updated successfully.", "success")
    else:
        flash(res['message'], "danger")
    return redirect(url_for('account'))


@app.route('/account/update-settings', methods=['POST'])
@login_required
def update_settings():
    """Updates user privacy, retention, and defensive security settings."""
    auto_quarantine = request.form.get('auto_quarantine_links') == 'on'
    sanitize_metadata = request.form.get('sanitize_metadata') == 'on'
    try:
        retention_days = int(request.form.get('retention_days', 90))
    except (ValueError, TypeError):
        retention_days = 90

    settings = {
        "auto_quarantine_links": auto_quarantine,
        "sanitize_metadata": sanitize_metadata,
        "retention_days": retention_days
    }
    update_user_privacy_settings(session['user_id'], settings)
    flash("Security and privacy preferences updated successfully.", "success")
    return redirect(url_for('account'))


@app.route('/account/clear-history', methods=['POST'])
@login_required
def clear_history():
    """Purges all user threat scans while keeping the account active."""
    res = clear_user_scans(session['user_id'])
    if res['success']:
        flash("Your scan history has been permanently wiped.", "success")
    else:
        flash("Failed to wipe scan history.", "danger")
    return redirect(url_for('account'))


@app.route('/account/export-data', methods=['GET'])
@login_required
def export_data():
    """GDPR/CCPA compliant export of all user activity and scans in JSON."""
    data = export_user_data(session['user_id'])
    if not data:
        flash("Could not compile export data.", "danger")
        return redirect(url_for('account'))

    json_str = json.dumps(data, indent=2)
    buffer = io.BytesIO(json_str.encode('utf-8'))
    filename = f"securesync_data_export_user_{session['user_id']}_{int(time.time())}.json"
    return send_file(
        buffer,
        mimetype='application/json',
        as_attachment=True,
        download_name=filename
    )


@app.route('/account/change-password', methods=['POST'])
@login_required
def change_password():
    """Updates account password with PBKDF2 verification."""
    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    res = change_user_password(session['user_id'], current_password, new_password)
    if res['success']:
        # Send security notification email for password change
        user = get_user_by_id(session['user_id'])
        if user and os.environ.get('SMTP_HOST'):
            send_security_notification(user['email'], user['username'], 'password_changed')
        flash(res['message'], 'success')
    else:
        flash(res['message'], 'danger')
    return redirect(url_for('account'))


@app.route('/account/delete', methods=['POST'])
@login_required
def delete_account():
    """Permanently erases user account and all scan history."""
    res = delete_user_account(session['user_id'])
    session.clear()
    flash(res['message'], 'success')
    return redirect(url_for('home'))


# -----------------------------------------------------------------------------
# Password Recovery & Email Dispatch
# -----------------------------------------------------------------------------
def _send_email(recipient_email: str, subject: str, text_body: str, html_body: str) -> bool:
    """
    Low-level SMTP email dispatcher. Supports STARTTLS (port 587) and SSL (port 465).
    Returns True on success, False if SMTP is not configured or an error occurs.
    """
    smtp_host = os.environ.get('SMTP_HOST')
    if not smtp_host:
        return False
    try:
        import smtplib
        from email.mime.text import MIMEText
        from email.mime.multipart import MIMEMultipart

        smtp_port = int(os.environ.get('SMTP_PORT', 587))
        smtp_user = os.environ.get('SMTP_USER')
        smtp_pass = os.environ.get('SMTP_PASSWORD') or os.environ.get('SMTP_PASS')
        mail_from = os.environ.get('SMTP_FROM') or smtp_user or 'noreply@securesync.internal'
        use_ssl = (os.environ.get('SMTP_USE_SSL', '').lower() in ('true', '1')) or (smtp_port == 465)
        use_tls = os.environ.get('SMTP_USE_TLS', 'true').lower() in ('true', '1') and not use_ssl and smtp_port != 25

        msg = MIMEMultipart('alternative')
        msg['Subject'] = subject
        msg['From'] = mail_from
        msg['To'] = recipient_email
        msg.attach(MIMEText(text_body, 'plain'))
        msg.attach(MIMEText(html_body, 'html'))

        if use_ssl:
            server = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=12)
            server.ehlo()
        else:
            server = smtplib.SMTP(smtp_host, smtp_port, timeout=12)
            server.ehlo()
            if use_tls:
                server.starttls()
                server.ehlo()

        if smtp_user and smtp_pass:
            server.login(smtp_user, smtp_pass)

        server.sendmail(mail_from, [recipient_email], msg.as_string())
        server.quit()
        app.logger.info(f"Email sent to {recipient_email} – subject: {subject}")
        return True
    except Exception as ex:
        app.logger.error(f"Email send error to {recipient_email}: {ex}")
        return False



def send_password_reset_email(recipient_email: str, username: str, reset_url: str) -> bool:
    """Wrapper that builds the password-reset HTML/text and calls _send_email."""
    safe_name = html.escape(username)
    text_body = (
        f"Hello {username},\n\n"
        "A password reset request was initiated for your SecureSync account.\n"
        f"Click the link below within 60 minutes to choose a new password:\n\n"
        f"{reset_url}\n\n"
        "If you did not request this, please disregard this email. Your credentials remain safe.\n\n"
        "– SecureSync Cyber Defense Team\n"
    )
    html_body = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#06090e; color:#e2e8f0; margin:0; padding:24px; }}
  .card {{ background:#0c121e; border:1px solid #1e293b; border-radius:12px; max-width:540px; margin:0 auto; padding:32px; }}
  .brand {{ color:#3b82f6; font-size:20px; font-weight:700; }}
  .sub {{ color:#94a3b8; font-size:13px; margin-top:4px; }}
  .content {{ color:#cbd5e1; font-size:14px; line-height:1.6; margin:22px 0; }}
  .btn {{ display:inline-block; background:#3b82f6; color:#fff; font-weight:700; font-size:14px; text-decoration:none; padding:12px 28px; border-radius:6px; }}
  .footer {{ margin-top:28px; padding-top:18px; border-top:1px solid #1e293b; color:#64748b; font-size:12px; }}
  .url-box {{ background:#080d16; border:1px solid #1e293b; padding:10px; border-radius:4px; word-break:break-all; font-family:monospace; font-size:12px; color:#3b82f6; margin-top:12px; }}
</style></head>
<body><div class="card">
  <div class="brand">🛡️ SecureSync</div>
  <div class="sub">Zero-Trust Threat Defense Platform</div>
  <div class="content">
    <p>Hello <strong>{safe_name}</strong>,</p>
    <p>A request was received to reset the password for your SecureSync account.</p>
    <p style="margin:24px 0;"><a href="{reset_url}" class="btn">Reset Password &rarr;</a></p>
    <p style="font-size:13px;color:#94a3b8;">This recovery link expires in <strong>60 minutes</strong> and can only be used once.</p>
    <div class="url-box">{reset_url}</div>
  </div>
  <div class="footer">If you did not submit this request, no action is required. Your account remains secured.<br>Automated Security Notification &bull; SecureSync Threat Operations</div>
</div></body></html>"""
    return _send_email(recipient_email, 'SecureSync – Password Recovery Request', text_body, html_body)


def send_otp_email(recipient_email: str, username: str, otp_code: str, purpose: str) -> bool:
    """Sends a 6-digit OTP code email for registration verification or suspicious login."""
    safe_name = html.escape(username)
    purpose_map = {
        'email_verify': ('Email Verification', 'verify your email address and activate your account'),
        'login_challenge': ('Security Check', 'confirm your identity due to an unusual login attempt'),
        'password_reset_otp': ('Password Reset Verification', 'reset your account password'),
    }
    title, reason = purpose_map.get(purpose, ('Security Code', 'complete your request'))
    expiry_min = OTP_EXPIRY_SECONDS // 60

    text_body = (
        f"Hello {username},\n\n"
        f"Your SecureSync {title} code is:\n\n"
        f"  {otp_code}\n\n"
        f"This code expires in {expiry_min} minutes and can only be used once.\n"
        "Do NOT share this code with anyone. SecureSync will never ask for it.\n\n"
        "If you did not request this code, please ignore this email.\n"
        "– SecureSync Security Team\n"
    )
    html_body = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#06090e; color:#e2e8f0; margin:0; padding:24px; }}
  .card {{ background:#0c121e; border:1px solid #1e293b; border-radius:12px; max-width:520px; margin:0 auto; padding:32px; }}
  .brand {{ color:#3b82f6; font-size:20px; font-weight:700; letter-spacing:0.5px; }}
  .sub {{ color:#94a3b8; font-size:13px; margin-top:4px; }}
  .content {{ color:#cbd5e1; font-size:14px; line-height:1.6; margin:22px 0; }}
  .otp-box {{ background:#0d1525; border:2px solid #3b82f6; border-radius:10px; padding:20px; text-align:center; margin:24px 0; }}
  .otp-code {{ font-family: 'Courier New', monospace; font-size:36px; font-weight:700; letter-spacing:10px; color:#3b82f6; }}
  .otp-note {{ color:#94a3b8; font-size:12px; margin-top:10px; }}
  .warning {{ background:rgba(239,68,68,0.12); border:1px solid rgba(239,68,68,0.3); border-radius:6px; padding:12px; color:#f87171; font-size:12px; margin-top:16px; }}
  .footer {{ margin-top:24px; padding-top:16px; border-top:1px solid #1e293b; color:#64748b; font-size:11px; }}
</style></head>
<body><div class="card">
  <div class="brand">🛡️ SecureSync</div>
  <div class="sub">Zero-Trust Threat Defense Platform</div>
  <div class="content">
    <p>Hello <strong>{safe_name}</strong>,</p>
    <p>Use the code below to {reason}:</p>
    <div class="otp-box">
      <div class="otp-code">{otp_code}</div>
      <div class="otp-note">Expires in {expiry_min} minutes &bull; Single use only</div>
    </div>
    <div class="warning">⚠️ Never share this code with anyone. SecureSync will never ask for it over phone or chat.</div>
  </div>
  <div class="footer">If you did not initiate this request, you can safely ignore this email.<br>Automated Security Notification &bull; SecureSync Threat Operations</div>
</div></body></html>"""
    return _send_email(recipient_email, f'SecureSync – {title} Code: {otp_code}', text_body, html_body)


def send_security_notification(recipient_email: str, username: str, event: str) -> bool:
    """Sends a security alert email for events like password changes or suspicious logins."""
    safe_name = html.escape(username)
    now_str = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    ip = get_client_ip()
    ua = request.headers.get('User-Agent', 'Unknown')[:80]

    event_map = {
        'password_changed': ('Password Changed', '⚠️ Your account password was changed.'),
        'suspicious_login': ('Suspicious Login Attempt', '🔒 A login from an unrecognized device was challenged.'),
        'login_verified': ('New Device Verified', '✅ Your identity was verified from a new device.'),
    }
    title, headline = event_map.get(event, ('Security Event', 'An account event occurred.'))

    text_body = (
        f"Hello {username},\n\n{headline}\n\n"
        f"Time: {now_str}\nIP: {ip}\nDevice: {ua}\n\n"
        "If this was not you, change your password immediately and contact support.\n"
        "– SecureSync Security Team\n"
    )
    html_body = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#06090e; color:#e2e8f0; margin:0; padding:24px; }}
  .card {{ background:#0c121e; border:1px solid #1e293b; border-radius:12px; max-width:520px; margin:0 auto; padding:32px; }}
  .brand {{ color:#3b82f6; font-size:20px; font-weight:700; }}
  .sub {{ color:#94a3b8; font-size:13px; margin-top:4px; }}
  .content {{ color:#cbd5e1; font-size:14px; line-height:1.6; margin:22px 0; }}
  .headline {{ font-size:16px; font-weight:600; color:#f1f3f7; margin-bottom:14px; }}
  .detail {{ background:#080d16; border:1px solid #1e293b; border-radius:6px; padding:14px; font-family:monospace; font-size:12px; color:#94a3b8; }}
  .action-warning {{ background:rgba(239,68,68,0.12); border:1px solid rgba(239,68,68,0.3); border-radius:6px; padding:12px; color:#f87171; font-size:12px; margin-top:16px; }}
  .footer {{ margin-top:24px; padding-top:16px; border-top:1px solid #1e293b; color:#64748b; font-size:11px; }}
</style></head>
<body><div class="card">
  <div class="brand">🛡️ SecureSync</div>
  <div class="sub">Security Notification</div>
  <div class="content">
    <p>Hello <strong>{safe_name}</strong>,</p>
    <div class="headline">{headline}</div>
    <div class="detail">Time: {now_str}<br>IP Address: {ip}<br>Device: {html.escape(ua)}</div>
    <div class="action-warning">If this was not you, <strong>change your password immediately</strong> and contact support.</div>
  </div>
  <div class="footer">Automated Security Alert &bull; SecureSync Threat Operations</div>
</div></body></html>"""
    return _send_email(recipient_email, f'SecureSync – Security Alert: {title}', text_body, html_body)


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Secure password reset request."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    direct_reset_url = None
    if request.method == 'POST':
        email = request.form.get('email', '').strip().replace('\x00', '')
        result = create_password_reset_token(email)
        if result:
            raw_token, username = result
            # Construct production or local reset URL
            base_url = (os.environ.get('APP_URL') or os.environ.get('RENDER_EXTERNAL_URL') or '').strip().rstrip('/')
            if base_url:
                reset_url = f"{base_url}/reset-password/{raw_token}"
            else:
                scheme = 'https' if (request.is_secure or os.environ.get('RENDER') or os.environ.get('SECURE_COOKIES', 'False').lower() in ('true', '1')) else request.scheme
                reset_url = url_for('reset_password', token=raw_token, _external=True, _scheme=scheme)

            smtp_host = os.environ.get('SMTP_HOST')
            if smtp_host:
                send_password_reset_email(email, username, reset_url)
                # In production when SMTP is configured, NEVER expose the token on screen
                direct_reset_url = None
            else:
                # Standalone local dev only: show token on UI only if not running on Render
                if not os.environ.get('RENDER') and not os.environ.get('DATABASE_URL'):
                    direct_reset_url = reset_url
                    app.logger.info(f"[DEV RESET LINK] {email}: {reset_url}")
                else:
                    direct_reset_url = None
                    app.logger.warning(f"Reset token generated for {email} but SMTP_HOST is not set on Render.")

        # Neutral response prevents email enumeration
        flash("If an account exists with that email, password recovery instructions have been sent. Please check your inbox.", "info")

    return render_template('forgot_password.html', direct_reset_url=direct_reset_url)



@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    """Processes verified password reset token."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        new_password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        if new_password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template('reset_password.html', token=token)

        res = verify_and_use_reset_token(token, new_password)
        if res['success']:
            flash(res['message'], 'success')
            return redirect(url_for('login'))
        else:
            flash(res['message'], 'danger')

    return render_template('reset_password.html', token=token)


# -----------------------------------------------------------------------------
# REST API Endpoints (All scanning & history protected by login_required)
# -----------------------------------------------------------------------------
@app.route('/api/stats', methods=['GET'])
@login_required
def get_stats():
    """Returns live statistics isolated to the logged-in user."""
    user_id = session.get('user_id')
    user_stats = get_user_stats(user_id)
    user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
    user_stats['plan_usage'] = get_user_plan_usage(user_id)
    return jsonify({
        "status": "success",
        "stats": user_stats
    })


@app.route('/api/samples', methods=['GET'])
def get_samples():
    """Returns sample test payloads."""
    return jsonify({
        "status": "success",
        "samples": PRESET_SAMPLES
    })


@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    """Returns model evaluation metrics."""
    if os.path.exists(METRICS_PATH):
        try:
            with open(METRICS_PATH, 'r') as f:
                metrics_data = json.load(f)
            return jsonify({
                "status": "success",
                "metrics": metrics_data
            })
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500
    return jsonify({"status": "error", "message": "Metrics file not found"}), 404


@app.route('/api/history', methods=['GET'])
@login_required
def get_history():
    """Strictly returns past scan history belonging to current user, with optional modality filter."""
    user_id = session.get('user_id')
    modality = request.args.get('modality')
    history_records = get_user_scans(user_id, limit=100, modality=modality)
    return jsonify({
        "status": "success",
        "history": history_records
    })


@app.route('/api/scan/<scan_id>', methods=['GET'])
@login_required
def get_single_scan(scan_id):
    """Retrieves full details for a scan strictly owned by the current user."""
    scan = get_scan_by_id(scan_id, session['user_id'])
    if not scan:
        return jsonify({"status": "error", "message": "Scan report not found or access denied."}), 404

    # Ensure evidence_timeline and explainable_risk are populated
    tech = scan.get('technical_details') or {}
    if 'evidence_timeline' not in scan and 'evidence_timeline' not in tech:
        scan['evidence_timeline'] = build_evidence_timeline(scan)
    else:
        scan['evidence_timeline'] = scan.get('evidence_timeline') or tech.get('evidence_timeline')

    if 'explainable_risk' not in scan and 'explainable_risk' not in tech:
        scan['explainable_risk'] = evaluate_explainable_risk(scan)
    else:
        scan['explainable_risk'] = scan.get('explainable_risk') or tech.get('explainable_risk')

    return jsonify({
        "status": "success",
        "scan": scan
    })


@app.route('/api/scan/<scan_id>', methods=['DELETE'])
@login_required
def delete_single_scan(scan_id):
    """User-controlled deletion of a specific scan strictly owned by the current user."""
    success = delete_user_scan(scan_id, session['user_id'])
    if not success:
        return jsonify({"status": "error", "message": "Scan record not found or access denied."}), 404
    return jsonify({
        "status": "success",
        "message": f"Scan record '{scan_id}' permanently deleted from your history."
    })


@app.route('/api/inspect-link', methods=['POST'])
@login_required
def api_inspect_link():
    """
    Safe Link Inspector API: Performs static zero-trust inspection of a submitted URL.
    Enforces strict SSRF defense. Never fetches live external URLs.
    """
    data = request.get_json(silent=True) or request.form
    raw_url = (data.get('url') or '').strip()
    if not raw_url:
        return jsonify({"status": "error", "message": "Please provide a URL to inspect."}), 400

    inspection = inspect_single_link(raw_url)
    return jsonify({
        "status": "success",
        "inspection": inspection
    })


@app.route('/api/scan/<scan_id>/pdf', methods=['GET'])
@login_required
def export_scan_pdf(scan_id):
    """Generates and downloads a formal forensic investigation report in PDF format."""
    scan = get_scan_by_id(scan_id, session['user_id'])
    if not scan:
        return jsonify({"status": "error", "message": "Scan report not found or access denied."}), 404

    analyst_name = session.get('full_name') or session.get('username') or "Security Analyst"
    pdf_buffer = generate_pdf_report(scan, analyst_name=analyst_name)
    clean_filename = f"securesync_forensic_report_{scan_id}.pdf"
    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=clean_filename
    )


@app.route('/api/scan/image', methods=['POST'])
@login_required
def scan_image():
    """
    Analyzes uploaded image for Quishing (QR code phishing), steganographic payloads,
    fake banking / visual invoice lures, metadata tampering, and entropy anomalies.
    """
    user_id = session.get('user_id')
    user = get_user_by_id(user_id)
    if not user:
        session.clear()
        return jsonify({"status": "error", "message": "User session expired."}), 401

    plan_usage = get_user_plan_usage(user['id'])
    if plan_usage.get('limit_reached'):
        return jsonify({
            "status": "error",
            "message": f"Daily scan limit reached for your Free plan ({plan_usage['daily_limit']} scans/day). Upgrade to Pro for unlimited scans.",
            "plan_limit_reached": True
        }), 429

    if is_scan_rate_limited(user['id']):
        return jsonify({"status": "error", "message": "Scan rate limit reached. Please wait a moment."}), 429

    if 'file' not in request.files:
        return jsonify({"status": "error", "message": "No image file provided in upload."}), 400

    file = request.files['file']
    raw_filename = file.filename or 'upload.jpg'
    filename = secure_filename(os.path.basename(raw_filename)) or 'upload.jpg'
    raw_bytes = file.read()

    is_valid, err_msg = validate_image_file(raw_bytes, filename)
    if not is_valid:
        del raw_bytes
        gc.collect()
        return jsonify({"status": "error", "message": err_msg}), 400

    try:
        detector = get_image_detector()
        result = detector.analyze(raw_bytes, filename=filename)
        del raw_bytes
        gc.collect()

        # Update in-memory session statistics
        stats["total_scanned"] += 1
        if result["is_threat"]:
            stats["suspicious_count"] += 1
        else:
            stats["legitimate_count"] += 1

        summary_msg = f"Image Forensics: {filename} ({result['forensic_details'].get('dimensions', 'N/A')}, {result['forensic_details'].get('format', 'Img')})"
        tech_details = dict(result.get('forensic_details') or {})
        tech_details['threat_category'] = result.get('threat_category', '')

        saved_scan_id = save_scan(
            user_id=user['id'],
            submitted_message=summary_msg,
            risk_score=result['risk_score'],
            risk_level=result['risk_level'],
            threat_classification=result['classification'],
            detection_reasons=result['reasons'],
            suspicious_indicators=result['indicators'],
            recommended_action=result['recommended_action'],
            modality='image',
            file_name=filename,
            file_hash=result['forensic_details'].get('sha256', ''),
            technical_details=tech_details
        )
        result['scan_id'] = saved_scan_id
        result['trust_passport'] = tech_details.get('trust_passport')
        result['evidence_timeline'] = build_evidence_timeline(result)
        result['explainable_risk'] = evaluate_explainable_risk(result)
        tech_details['evidence_timeline'] = result['evidence_timeline']
        tech_details['explainable_risk'] = result['explainable_risk']

        user_stats = get_user_stats(user['id'])
        user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
        user_stats['plan_usage'] = get_user_plan_usage(user['id'])

        return jsonify({
            "status": "success",
            "analysis": result,
            "updated_stats": user_stats
        })
    except Exception as e:
        app.logger.error(f"Image scan error: {e}", exc_info=True)
        return jsonify({"status": "error", "message": f"Image forensic engine error: {str(e)}"}), 500


@app.route('/api/scan/audio', methods=['POST'])
@login_required
def scan_audio():
    """
    Analyzes uploaded audio for synthetic voice cloning (Deepfake Audio),
    vishing frequency artifacts, spectral roll-off anomalies, and ultrasonic carriers.
    """
    user_id = session.get('user_id')
    user = get_user_by_id(user_id)
    if not user:
        session.clear()
        return jsonify({"status": "error", "message": "User session expired."}), 401

    plan_usage = get_user_plan_usage(user['id'])
    if plan_usage.get('limit_reached'):
        return jsonify({
            "status": "error",
            "message": f"Daily scan limit reached for your Free plan ({plan_usage['daily_limit']} scans/day). Upgrade to Pro for unlimited scans.",
            "plan_limit_reached": True
        }), 429

    if is_scan_rate_limited(user['id']):
        return jsonify({"status": "error", "message": "Scan rate limit reached. Please wait a moment."}), 429

    if 'file' not in request.files:
        return jsonify({"status": "error", "message": "No audio file provided in upload."}), 400

    file = request.files['file']
    raw_filename = file.filename or 'recording.wav'
    filename = secure_filename(os.path.basename(raw_filename)) or 'recording.wav'
    raw_bytes = file.read()

    is_valid, err_msg = validate_audio_file(raw_bytes, filename)
    if not is_valid:
        del raw_bytes
        gc.collect()
        return jsonify({"status": "error", "message": err_msg}), 400

    try:
        detector = get_audio_detector()
        result = detector.analyze(raw_bytes, filename=filename)
        del raw_bytes
        gc.collect()

        stats["total_scanned"] += 1
        if result["is_threat"]:
            stats["suspicious_count"] += 1
        else:
            stats["legitimate_count"] += 1

        summary_msg = f"Audio Forensics: {filename} ({result['forensic_details'].get('format', 'Audio')}, {result['forensic_details'].get('duration_seconds', 0)}s)"
        tech_details = dict(result.get('forensic_details') or {})
        tech_details['threat_category'] = result.get('threat_category', '')

        saved_scan_id = save_scan(
            user_id=user['id'],
            submitted_message=summary_msg,
            risk_score=result['risk_score'],
            risk_level=result['risk_level'],
            threat_classification=result['classification'],
            detection_reasons=result['reasons'],
            suspicious_indicators=result['indicators'],
            recommended_action=result['recommended_action'],
            modality='audio',
            file_name=filename,
            file_hash=result['forensic_details'].get('sha256', ''),
            technical_details=tech_details
        )
        result['scan_id'] = saved_scan_id
        result['trust_passport'] = tech_details.get('trust_passport')
        result['evidence_timeline'] = build_evidence_timeline(result)
        result['explainable_risk'] = evaluate_explainable_risk(result)
        tech_details['evidence_timeline'] = result['evidence_timeline']
        tech_details['explainable_risk'] = result['explainable_risk']

        user_stats = get_user_stats(user['id'])
        user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
        user_stats['plan_usage'] = get_user_plan_usage(user['id'])

        return jsonify({
            "status": "success",
            "analysis": result,
            "updated_stats": user_stats
        })
    except Exception as e:
        app.logger.error(f"Audio scan error: {e}", exc_info=True)
        return jsonify({"status": "error", "message": f"Audio forensic engine error: {str(e)}"}), 500


@app.route('/api/scan/video', methods=['POST'])
@login_required
def scan_video():
    """
    Analyzes uploaded video for synthetic deepfake manipulation, AI face synthesis tools,
    container atom anomalies, audio-visual track desynchronization, and embedded phishing links.
    """
    user_id = session.get('user_id')
    user = get_user_by_id(user_id)
    if not user:
        session.clear()
        return jsonify({"status": "error", "message": "User session expired."}), 401

    plan_usage = get_user_plan_usage(user['id'])
    if plan_usage.get('limit_reached'):
        return jsonify({
            "status": "error",
            "message": f"Daily scan limit reached for your Free plan ({plan_usage['daily_limit']} scans/day). Upgrade to Pro for unlimited scans.",
            "plan_limit_reached": True
        }), 429

    if is_scan_rate_limited(user['id']):
        return jsonify({"status": "error", "message": "Scan rate limit reached. Please wait a moment."}), 429

    if 'file' not in request.files:
        return jsonify({"status": "error", "message": "No video file provided in upload."}), 400

    file = request.files['file']
    raw_filename = file.filename or 'video.mp4'
    filename = secure_filename(os.path.basename(raw_filename)) or 'video.mp4'
    raw_bytes = file.read()

    is_valid, err_msg = validate_video_file(raw_bytes, filename)
    if not is_valid:
        del raw_bytes
        gc.collect()
        return jsonify({"status": "error", "message": err_msg}), 400

    try:
        detector = get_video_detector()
        result = detector.analyze(raw_bytes, filename=filename)
        del raw_bytes
        gc.collect()

        stats["total_scanned"] += 1
        if result["is_threat"]:
            stats["suspicious_count"] += 1
        else:
            stats["legitimate_count"] += 1

        summary_msg = f"Video Forensics: {filename} ({result['forensic_details'].get('container', 'Video')})"
        tech_details = dict(result.get('forensic_details') or {})
        tech_details['threat_category'] = result.get('threat_category', '')

        saved_scan_id = save_scan(
            user_id=user['id'],
            submitted_message=summary_msg,
            risk_score=result['risk_score'],
            risk_level=result['risk_level'],
            threat_classification=result['classification'],
            detection_reasons=result['reasons'],
            suspicious_indicators=result['indicators'],
            recommended_action=result['recommended_action'],
            modality='video',
            file_name=filename,
            file_hash=result['forensic_details'].get('sha256', ''),
            technical_details=tech_details
        )
        result['scan_id'] = saved_scan_id
        result['trust_passport'] = tech_details.get('trust_passport')
        result['evidence_timeline'] = build_evidence_timeline(result)
        result['explainable_risk'] = evaluate_explainable_risk(result)
        tech_details['evidence_timeline'] = result['evidence_timeline']
        tech_details['explainable_risk'] = result['explainable_risk']

        user_stats = get_user_stats(user['id'])
        user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
        user_stats['plan_usage'] = get_user_plan_usage(user['id'])

        return jsonify({
            "status": "success",
            "analysis": result,
            "updated_stats": user_stats
        })
    except Exception as e:
        app.logger.error(f"Video scan error: {e}", exc_info=True)
        return jsonify({"status": "error", "message": f"Video forensic engine error: {str(e)}"}), 500


@app.route('/api/scan', methods=['POST'])
@login_required
def scan_message():
    """
    Analyzes submitted message text via dual NLP + Heuristic Threat Engine.
    Persists scan record permanently in PostgreSQL/SQLite.
    """
    user_id = session.get('user_id')
    user = get_user_by_id(user_id)
    if not user:
        session.clear()
        return jsonify({
            "status": "error",
            "message": "User session is invalid or user not found. Please log in again."
        }), 401

    plan_usage = get_user_plan_usage(user['id'])
    if plan_usage.get('limit_reached'):
        return jsonify({
            "status": "error",
            "message": f"Daily scan limit reached for your Free plan ({plan_usage['daily_limit']} scans/day). Upgrade to Pro for unlimited scans.",
            "plan_limit_reached": True
        }), 429

    if is_scan_rate_limited(user['id']):
        return jsonify({
            "status": "error",
            "message": "Scan rate limit exceeded. Please wait a moment before analyzing more messages."
        }), 429

    data = request.get_json(silent=True)
    if not data or 'message' not in data:
        return jsonify({
            "status": "error",
            "message": "No message text provided in request body."
        }), 400

    raw_text = data.get('message', '').strip().replace('\x00', '')
    if not raw_text:
        return jsonify({
            "status": "error",
            "message": "Message cannot be empty. Please enter an email, SMS, or message transcript."
        }), 400

    if len(raw_text) > 50000:
        return jsonify({
            "status": "error",
            "message": "Message exceeds maximum permitted length (50,000 characters)."
        }), 400

    try:
        analysis = analyze_message(raw_text)

        # Update in-memory session statistics
        stats["total_scanned"] += 1
        if analysis["is_scam"]:
            stats["suspicious_count"] += 1
        else:
            stats["legitimate_count"] += 1

        tech_details = {
            "threat_category": analysis.get('threat_category', 'General Threat'),
            "linguistic_metrics": analysis.get('evidence', {}).get('linguistic_metrics', {})
        }

        # Save scan report permanently to database strictly linked to authenticated user['id']
        saved_scan_id = save_scan(
            user_id=user['id'],
            submitted_message=raw_text,
            risk_score=analysis.get('risk_score', 0),
            risk_level=analysis.get('risk_level', 'LOW'),
            threat_classification=analysis.get('classification', 'Legitimate'),
            detection_reasons=analysis.get('reasons', []),
            suspicious_indicators=analysis.get('indicators', []),
            recommended_action=analysis.get('recommended_action', ''),
            modality='text',
            technical_details=tech_details
        )

        analysis['scan_id'] = saved_scan_id
        analysis['trust_passport'] = tech_details.get('trust_passport')
        # Safe link inspector on extracted URLs
        raw_links = analysis.get('quarantined_urls') or analysis.get('links') or []
        analysis['inspected_links'] = [inspect_single_link(l.get('original_raw', '') if isinstance(l, dict) else str(l)) for l in raw_links]
        analysis['evidence_timeline'] = build_evidence_timeline(analysis)
        analysis['explainable_risk'] = evaluate_explainable_risk(analysis)
        tech_details['evidence_timeline'] = analysis['evidence_timeline']
        tech_details['explainable_risk'] = analysis['explainable_risk']
        tech_details['inspected_links'] = analysis['inspected_links']

        # Fetch updated user-specific statistics
        user_stats = get_user_stats(user['id'])
        user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
        user_stats['plan_usage'] = get_user_plan_usage(user['id'])

        return jsonify({
            "status": "success",
            "analysis": analysis,
            "updated_stats": user_stats
        })

    except ValueError as ve:
        app.logger.warning(f"Scan validation error: {ve}")
        return jsonify({
            "status": "error",
            "message": str(ve)
        }), 400
    except Exception as e:
        app.logger.error(f"Error during message scanning: {e}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": f"Scanning engine encountered an error: {str(e)}"
        }), 500


@app.route('/api/scan-file', methods=['POST'])
@login_required
def scan_file():
    """
    Parses and analyzes uploaded WhatsApp chat export (.txt) or CSV file.
    Protected by login_required.
    """
    user_id = session.get('user_id')
    user = get_user_by_id(user_id)
    if not user:
        session.clear()
        return jsonify({
            "status": "error",
            "message": "User session is invalid or user not found. Please log in again."
        }), 401

    plan_usage = get_user_plan_usage(user['id'])
    if plan_usage.get('limit_reached'):
        return jsonify({
            "status": "error",
            "message": f"Daily scan limit reached for your Free plan ({plan_usage['daily_limit']} scans/day). Upgrade to Pro for unlimited scans.",
            "plan_limit_reached": True
        }), 429

    if is_scan_rate_limited(user['id']):
        return jsonify({
            "status": "error",
            "message": "Scan rate limit reached. Please wait before uploading another file."
        }), 429

    if 'file' not in request.files:
        return jsonify({"status": "error", "message": "No file uploaded"}), 400

    file = request.files['file']
    raw_filename = file.filename or ''
    filename = secure_filename(os.path.basename(raw_filename)) or ''

    if not filename:
        return jsonify({"status": "error", "message": "Empty filename provided."}), 400

    allowed_exts = ('.txt', '.csv', '.pdf')
    if not any(filename.lower().endswith(ext) for ext in allowed_exts):
        return jsonify({"status": "error", "message": "Unsupported file format. Please upload a Document (.pdf, .txt), WhatsApp chat export (.txt), or CSV spreadsheet (.csv)."}), 400

    try:
        raw_bytes = file.read()
        if not raw_bytes:
            return jsonify({"status": "error", "message": "Uploaded file is empty (0 bytes)."}), 400

        file_size_bytes = len(raw_bytes)
        if file_size_bytes > 100 * 1024 * 1024:
            del raw_bytes
            gc.collect()
            return jsonify({"status": "error", "message": "File exceeds maximum size limit (100 MB)."}), 400

        # ---------------------------------------------------------------------
        # 1. PDF Document Upload & Text Extraction Pipeline
        # ---------------------------------------------------------------------
        if filename.lower().endswith('.pdf'):
            import hashlib
            from multimodal_detector import calculate_entropy
            try:
                import pypdf
                HAS_PYPDF = True
            except ImportError:
                HAS_PYPDF = False

            if not HAS_PYPDF:
                return jsonify({"status": "error", "message": "PDF parsing engine (pypdf) is not installed on server."}), 500

            file_hash = hashlib.sha256(raw_bytes).hexdigest()
            entropy = calculate_entropy(raw_bytes)

            # PDF structural security check (distinguishing malware/file-security from scam)
            raw_str = raw_bytes.decode('latin-1', errors='ignore')
            file_security_notes = []
            if '/JavaScript' in raw_str or '/JS' in raw_str:
                file_security_notes.append("Active PDF JavaScript (/JavaScript or /JS) dictionary element detected.")
            if '/Launch' in raw_str:
                file_security_notes.append("External execution action (/Launch) dictionary detected.")
            if '/OpenAction' in raw_str:
                file_security_notes.append("Automatic trigger action (/OpenAction) detected.")
            if '/EmbeddedFiles' in raw_str:
                file_security_notes.append("Embedded file payload (/EmbeddedFiles) detected.")

            try:
                pdf_reader = pypdf.PdfReader(io.BytesIO(raw_bytes))
                num_pages = len(pdf_reader.pages)
                extracted_pages = []
                # To prevent excessive processing time on 100 MB documents with thousands of pages
                max_pages_to_extract = min(num_pages, 50)
                for i in range(max_pages_to_extract):
                    try:
                        p = pdf_reader.pages[i]
                        pt = p.extract_text() or ''
                        if pt.strip():
                            extracted_pages.append(pt.strip())
                    except Exception:
                        continue
                full_text = "\n\n".join(extracted_pages).strip()
            except Exception as e:
                app.logger.warning(f"Error reading PDF pages with pypdf: {e}")
                full_text = ""
                num_pages = 0

            del raw_bytes
            gc.collect()

            if not full_text:
                full_text = f"[Document: {filename} - Document scanned or encrypted without plain text stream]"

            scan_res = analyze_message(full_text)
            is_scam = scan_res.get("is_scam", False)
            if is_scam:
                stats["suspicious_count"] += 1
            else:
                stats["legitimate_count"] += 1
            stats["total_scanned"] += 1

            tech_details = {
                "modality": "document",
                "document_format": "PDF",
                "filename": filename,
                "file_size_bytes": file_size_bytes,
                "page_count": num_pages,
                "entropy": entropy,
                "file_security_checks": file_security_notes,
                "threat_category": scan_res.get('threat_category', 'Document Security'),
                "linguistic_metrics": scan_res.get('evidence', {}).get('linguistic_metrics', {})
            }

            saved_scan_id = save_scan(
                user_id=user['id'],
                submitted_message=full_text[:4000],
                risk_score=scan_res.get('risk_score', 0),
                risk_level=scan_res.get('risk_level', 'LOW'),
                threat_classification=scan_res.get('classification', 'Legitimate'),
                detection_reasons=scan_res.get('reasons', []),
                suspicious_indicators=scan_res.get('indicators', []),
                recommended_action=scan_res.get('recommended_action', ''),
                modality='document',
                file_name=filename,
                file_hash=file_hash,
                technical_details=tech_details
            )
            scan_res['scan_id'] = saved_scan_id
            scan_res['trust_passport'] = tech_details.get('trust_passport')
            scan_res['evidence_timeline'] = build_evidence_timeline(scan_res)
            scan_res['explainable_risk'] = evaluate_explainable_risk(scan_res)
            scan_res['modality'] = 'document'
            scan_res['filename'] = filename
            scan_res['page_count'] = num_pages
            scan_res['file_security_checks'] = file_security_notes

            user_stats = get_user_stats(user['id'])
            user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
            user_stats['plan_usage'] = get_user_plan_usage(user['id'])

            return jsonify({
                "status": "success",
                "is_document": True,
                "modality": "document",
                "filename": filename,
                "page_count": num_pages,
                "file_security_checks": file_security_notes,
                "total_processed": 1,
                "scams_detected": 1 if is_scam else 0,
                "legitimate_verified": 0 if is_scam else 1,
                "analysis": scan_res,
                "results": [scan_res],
                "updated_stats": user_stats
            })

        # Handle UTF-16 BOM or UTF-8 BOM
        if raw_bytes.startswith(b'\xff\xfe') or raw_bytes.startswith(b'\xfe\xff'):
            try:
                content = raw_bytes.decode('utf-16')
            except Exception:
                content = raw_bytes.decode('utf-8', errors='ignore')
        elif len(raw_bytes) > 2 and raw_bytes[1:2] == b'\x00' and raw_bytes[3:4] == b'\x00':
            try:
                content = raw_bytes.decode('utf-16')
            except Exception:
                content = raw_bytes.decode('utf-8', errors='ignore')
        else:
            content = raw_bytes.decode('utf-8-sig', errors='ignore')

        # Fix NUL (0x00) parsing error by eliminating all null characters immediately
        content = content.replace('\x00', '')
        lines = content.splitlines()

        messages_to_scan = []

        if filename.lower().endswith('.csv'):
            import csv
            reader = csv.reader(io.StringIO(content))
            header = next(reader, None)
            text_col = 0
            if header:
                lower_header = [h.strip().lower().replace('\x00', '') for h in header]
                if 'message' in lower_header:
                    text_col = lower_header.index('message')
                elif 'text' in lower_header:
                    text_col = lower_header.index('text')
            for row in reader:
                if row and len(row) > text_col:
                    clean_row_text = row[text_col].strip().replace('\x00', '')
                    if clean_row_text:
                        messages_to_scan.append({
                            "sender": "CSV Record",
                            "timestamp": "",
                            "text": clean_row_text
                        })
        else:
            # WhatsApp chat export parser (.txt)
            wa_pattern = re.compile(
                r'^(?:\[?(\d{1,2}[/-]\d{1,2}[/-]\d{2,4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s+[APMapm]{2})?)\]?)\s*[-:]?\s*([^:]+):\s*(.+)$'
            )

            has_wa_timestamps = any(wa_pattern.match(l.strip()) for l in lines if l.strip())

            if not has_wa_timestamps:
                # Text Document Upload (Resume, Academic Paper, Technical Report in .txt format)
                import hashlib
                from multimodal_detector import calculate_entropy
                file_hash = hashlib.sha256(raw_bytes).hexdigest()
                entropy = calculate_entropy(raw_bytes)

                scan_res = analyze_message(content)
                is_scam = scan_res.get("is_scam", False)
                if is_scam:
                    stats["suspicious_count"] += 1
                else:
                    stats["legitimate_count"] += 1
                stats["total_scanned"] += 1

                tech_details = {
                    "modality": "document",
                    "document_format": "TXT",
                    "filename": filename,
                    "file_size_bytes": len(raw_bytes),
                    "entropy": entropy,
                    "threat_category": scan_res.get('threat_category', 'Document Security'),
                    "linguistic_metrics": scan_res.get('evidence', {}).get('linguistic_metrics', {})
                }

                saved_scan_id = save_scan(
                    user_id=user['id'],
                    submitted_message=content[:4000],
                    risk_score=scan_res.get('risk_score', 0),
                    risk_level=scan_res.get('risk_level', 'LOW'),
                    threat_classification=scan_res.get('classification', 'Legitimate'),
                    detection_reasons=scan_res.get('reasons', []),
                    suspicious_indicators=scan_res.get('indicators', []),
                    recommended_action=scan_res.get('recommended_action', ''),
                    modality='document',
                    file_name=filename,
                    file_hash=file_hash,
                    technical_details=tech_details
                )
                scan_res['scan_id'] = saved_scan_id
                scan_res['trust_passport'] = tech_details.get('trust_passport')
                scan_res['evidence_timeline'] = build_evidence_timeline(scan_res)
                scan_res['explainable_risk'] = evaluate_explainable_risk(scan_res)
                scan_res['modality'] = 'document'
                scan_res['filename'] = filename

                user_stats = get_user_stats(user['id'])
                user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
                user_stats['plan_usage'] = get_user_plan_usage(user['id'])

                return jsonify({
                    "status": "success",
                    "is_document": True,
                    "modality": "document",
                    "filename": filename,
                    "total_processed": 1,
                    "scams_detected": 1 if is_scam else 0,
                    "legitimate_verified": 0 if is_scam else 1,
                    "analysis": scan_res,
                    "results": [scan_res],
                    "updated_stats": user_stats
                })

            current_msg = None
            for line in lines:
                line_str = line.strip().replace('\x00', '')
                if not line_str:
                    continue
                match = wa_pattern.match(line_str)
                if match:
                    if current_msg:
                        messages_to_scan.append(current_msg)
                    current_msg = {
                        "timestamp": match.group(1),
                        "sender": match.group(2).strip().replace('\x00', ''),
                        "text": match.group(3).strip().replace('\x00', '')
                    }
                else:
                    if current_msg:
                        current_msg["text"] += " " + line_str
                    else:
                        messages_to_scan.append({
                            "timestamp": "",
                            "sender": "Unknown Sender",
                            "text": line_str
                        })
            if current_msg:
                messages_to_scan.append(current_msg)


        capped_messages = messages_to_scan[:200]
        results = []
        batch_scam_count = 0
        batch_legit_count = 0

        for item in capped_messages:
            scan_res = analyze_message(item["text"])
            is_scam = scan_res["is_scam"]
            if is_scam:
                batch_scam_count += 1
                stats["suspicious_count"] += 1
            else:
                batch_legit_count += 1
                stats["legitimate_count"] += 1
            stats["total_scanned"] += 1

            # Save batch item to user history as well
            save_scan(
                user_id=user['id'],
                submitted_message=item["text"],
                risk_score=scan_res.get('risk_score', 0),
                risk_level=scan_res.get('risk_level', 'LOW'),
                threat_classification=scan_res.get('classification', 'Legitimate'),
                detection_reasons=scan_res.get('reasons', []),
                suspicious_indicators=scan_res.get('indicators', []),
                recommended_action=scan_res.get('recommended_action', '')
            )

            results.append({
                "timestamp": item.get("timestamp", ""),
                "sender": item.get("sender", "Unknown"),
                "text": item["text"],
                "safe_display_text": scan_res["safe_display_text"],
                "classification": scan_res["classification"],
                "is_scam": is_scam,
                "confidence": scan_res["confidence"],
                "risk_level": scan_res["risk_level"],
                "indicators": scan_res["indicators"],
                "links": scan_res["links"]
            })

        user_stats = get_user_stats(user['id'])
        user_stats['model_accuracy'] = stats.get('model_accuracy', 95.65)
        user_stats['plan_usage'] = get_user_plan_usage(user['id'])

        return jsonify({
            "status": "success",
            "total_processed": len(results),
            "scams_detected": batch_scam_count,
            "legitimate_verified": batch_legit_count,
            "results": results,
            "updated_stats": user_stats
        })

    except Exception as e:
        app.logger.error(f"Error parsing file: {e}", exc_info=True)
        return jsonify({"status": "error", "message": f"Failed to parse file: {str(e)}"}), 500


@app.route('/health')
def health():
    """Production health check endpoint."""
    return jsonify({
        "status": "healthy",
        "service": "SecureSync",
        "database": "connected",
        "model": "loaded",
        "timestamp": datetime.now(timezone.utc).isoformat()
    })


@app.route('/health/email-config')
@login_required
def health_email_config():
    """
    Safe diagnostic endpoint that reports which email environment variables
    are present (keys only, never values) to debug production email delivery.
    """
    smtp_keys = ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USER', 'SMTP_PASSWORD', 'SMTP_PASS',
                 'SMTP_FROM', 'SMTP_USE_SSL', 'SMTP_USE_TLS',
                 'APP_URL', 'RENDER_EXTERNAL_URL', 'RENDER', 'DATABASE_URL']
    config = {}
    for key in smtp_keys:
        val = os.environ.get(key)
        if val:
            # Mask the value: only show length and first/last char
            masked = f"set ({len(val)} chars)"
        else:
            masked = "NOT SET"
        config[key] = masked

    # Test SMTP connectivity if SMTP_HOST is set
    smtp_test = None
    smtp_host = os.environ.get('SMTP_HOST')
    if smtp_host:
        try:
            import smtplib
            smtp_port = int(os.environ.get('SMTP_PORT', 587))
            use_ssl = (os.environ.get('SMTP_USE_SSL', '').lower() in ('true', '1')) or (smtp_port == 465)
            if use_ssl:
                server = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10)
            else:
                server = smtplib.SMTP(smtp_host, smtp_port, timeout=10)
                server.ehlo()
                if smtp_port not in (25,):
                    server.starttls()
                    server.ehlo()

            smtp_user = os.environ.get('SMTP_USER')
            smtp_pass = os.environ.get('SMTP_PASSWORD') or os.environ.get('SMTP_PASS')
            if smtp_user and smtp_pass:
                server.login(smtp_user, smtp_pass)
                smtp_test = "SMTP login OK"
            else:
                smtp_test = "SMTP connected but no credentials to test login"
            server.quit()
        except Exception as ex:
            smtp_test = f"SMTP error: {str(ex)}"
    else:
        smtp_test = "SMTP_HOST not set – email dispatch disabled"

    return jsonify({
        "status": "ok",
        "email_config": config,
        "smtp_connectivity_test": smtp_test,
        "timestamp": datetime.now(timezone.utc).isoformat()
    })


# -----------------------------------------------------------------------------
# Security Headers & Error Handlers
# -----------------------------------------------------------------------------
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob: https:; "
        "media-src 'self' blob: data:; "
        "frame-src 'self' blob:; "
        "object-src 'self' blob:; "
        "connect-src 'self';"
    )
    if request.path.startswith('/static/'):
        response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate, max-age=0'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    if request.is_secure or request.headers.get('X-Forwarded-Proto') == 'https':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


@app.errorhandler(404)
def page_not_found(e):
    return render_template('errors/404.html'), 404

@app.errorhandler(403)
def forbidden(e):
    return render_template('errors/403.html'), 403

@app.errorhandler(429)
def rate_limit_exceeded(e):
    return render_template('errors/429.html'), 429

@app.errorhandler(413)
def request_entity_too_large(e):
    if request.path.startswith('/api/'):
        return jsonify({
            "status": "error",
            "message": "File exceeds maximum permitted upload size of 100 MB. Please choose a file up to 100 MB.",
            "max_size_mb": 100
        }), 413
    return render_template('errors/429.html'), 413


@app.errorhandler(500)
def internal_server_error(e):
    return render_template('errors/500.html'), 500


# -----------------------------------------------------------------------------
# Main Application Execution
# -----------------------------------------------------------------------------
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5001))
    debug_mode = os.environ.get('FLASK_DEBUG', 'False').lower() in ('true', '1')

    print("\n" + "=" * 70)
    print("  🚀 SecureSync – SMS/WhatsApp Threat Defense System")
    print(f"  📡 Console active at: http://127.0.0.1:{port}")
    print("  🛡️  Zero-Trust Engine: Online & Ready")
    print("=" * 70 + "\n")

    app.run(host='0.0.0.0', port=port, debug=debug_mode)
