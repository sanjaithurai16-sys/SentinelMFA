"""SentinelMFA v2 - AI-Powered Identity & Threat Defense Platform (Flask App).

Preserves all v1 features, accounts, face templates, and login history while
adding QR TOTP MFA, backup recovery codes, trusted devices, account lockout
with recovery, privacy-preserving device fingerprinting, offline location
intelligence, explicit ML vs rule-based separation, personal security score,
change password, logout from all devices, notifications, audit logs, security
timeline, admin user management, exportable security reports, and system health.
"""

from __future__ import annotations

import csv
import importlib.metadata
import io
import json
import platform
import shutil
import statistics
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any

import cv2
import flask
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect

from config import Config
from core.database import get_connection, init_db, seed_demo_data, utc_iso, utc_now
from core.face_auth import (
    LIVENESS_DISCLAIMER,
    enroll_face_images,
    verify_face_image,
)
from core.location_intel import estimate_location
from core.risk_engine import RiskEngine
from core.security import (
    check_rate_limit,
    compute_device_fingerprint,
    generate_otp,
    generate_recovery_codes,
    generate_token,
    hash_otp,
    hash_password,
    hash_recovery_code,
    hash_token,
    parse_iso,
    parse_user_agent,
    record_rate_limit_failure,
    reset_rate_limit,
    safe_csv_cell,
    validate_password_strength,
    validate_registration,
    verify_otp_hash,
    verify_password,
)
from core.totp_auth import (
    decrypt_secret,
    encrypt_secret,
    generate_qr_data_url,
    generate_totp_secret,
    get_demo_current_code,
    get_totp_uri,
    verify_totp_code,
)

csrf = CSRFProtect()
APP_START_TIME = time.monotonic()


def create_app(config_class: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    csrf.init_app(app)

    # Safe schema init + non-destructive v1->v2 migrations + fresh-DB demo seed
    init_db(app.config["DATABASE_PATH"])
    seed_demo_data(app.config["DATABASE_PATH"])

    risk_engine = RiskEngine(
        model_path=app.config["ML_MODEL_PATH"],
        metrics_path=app.config["ML_METRICS_PATH"],
        medium_threshold=app.config["RISK_MEDIUM_THRESHOLD"],
        high_threshold=app.config["RISK_HIGH_THRESHOLD"],
    )
    app.extensions["risk_engine"] = risk_engine

    # ------------------------------------------------------------------
    # Request Lifecycle & Security Headers
    # ------------------------------------------------------------------
    def get_db():
        if "db" not in g:
            g.db = get_connection(app.config["DATABASE_PATH"])
        return g.db

    @app.teardown_appcontext
    def close_db(_exc: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def _client_ip() -> str:
        return (request.remote_addr or "127.0.0.1").strip()

    def _device_ctx() -> dict[str, str]:
        sig, label = parse_user_agent(request.headers.get("User-Agent"))
        fp_hash = compute_device_fingerprint(
            app.config["SECRET_KEY"],
            sig,
            request.headers.get("Accept-Language"),
            request.headers.get("Sec-CH-UA-Platform"),
        )
        ip_addr = _client_ip()
        loc = estimate_location(ip_addr)
        return {
            "ip_address": ip_addr,
            "device_signature": sig,
            "device_info": label,
            "fingerprint_hash": fp_hash,
            "approx_location": loc["location"],
            "country_code": loc["country_code"],
        }

    @app.before_request
    def load_current_user() -> None:
        g.current_user = None
        g.unread_notifications = 0
        # Skip DB/session lookups for static assets (CSS, JS, images)
        if request.endpoint == "static":
            return
        user_id = session.get("user_id")
        if user_id and session.get("authenticated"):
            db = get_db()
            row = db.execute(
                """
                SELECT id, full_name, email, username, role, face_enrolled,
                       face_enrolled_at, totp_enabled, totp_enrolled_at,
                       email_otp_enabled, session_version, locked_until,
                       failed_streak, password_changed_at, created_at, last_login_at
                FROM users
                WHERE id = ? AND is_active = 1
                """,
                (user_id,),
            ).fetchone()
            if not row:
                session.clear()
                return

            # Enforce "Logout from all devices" session_version & individual revocation
            if int(session.get("session_version", 0)) != int(row["session_version"]):
                session.clear()
                return

            sess_tok_hash = session.get("active_session_hash")
            if sess_tok_hash:
                active_row = db.execute(
                    "SELECT revoked, last_seen_at FROM active_sessions WHERE session_token_hash = ?",
                    (sess_tok_hash,),
                ).fetchone()
                if active_row and int(active_row["revoked"]) == 1:
                    session.clear()
                    return
                # Throttle last_seen_at writes to once per 60s to avoid SQLite/OneDrive lock churn
                last_seen_dt = parse_iso(active_row["last_seen_at"]) if active_row else None
                if last_seen_dt is None or (utc_now() - last_seen_dt).total_seconds() >= 60:
                    db.execute(
                        "UPDATE active_sessions SET last_seen_at = ? WHERE session_token_hash = ?",
                        (utc_iso(), sess_tok_hash),
                    )
                    db.commit()

            g.current_user = dict(row)
            if row["role"] == "admin":
                g.unread_notifications = int(
                    db.execute(
                        "SELECT COUNT(*) FROM notifications WHERE (user_id = ? OR scope = 'admin') AND is_read = 0",
                        (row["id"],),
                    ).fetchone()[0]
                )
            else:
                g.unread_notifications = int(
                    db.execute(
                        "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND scope = 'user' AND is_read = 0",
                        (row["id"],),
                    ).fetchone()[0]
                )

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(self), microphone=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data: blob:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "media-src 'self' blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
        return response

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "app_version": app.config["APP_VERSION"],
            "app_tagline": app.config["APP_TAGLINE"],
            "current_user": getattr(g, "current_user", None),
            "unread_notifications": getattr(g, "unread_notifications", 0),
            "demo_mode": app.config["DEMO_MODE"],
            "liveness_disclaimer": LIVENESS_DISCLAIMER,
        }

    # ------------------------------------------------------------------
    # Template Filters
    # ------------------------------------------------------------------
    @app.template_filter("fmt_dt")
    def fmt_dt(value: str | None) -> str:
        dt = parse_iso(value)
        if not dt:
            return "—"
        return dt.strftime("%Y-%m-%d %H:%M UTC")

    @app.template_filter("risk_slug")
    def risk_slug(level: str | None) -> str:
        text = (level or "").lower()
        if "high" in text:
            return "high"
        if "medium" in text:
            return "medium"
        return "low"

    @app.template_filter("from_json")
    def from_json(value: str | None) -> Any:
        if not value:
            return None
        try:
            return json.loads(value)
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Decorators
    # ------------------------------------------------------------------
    def login_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not getattr(g, "current_user", None):
                flash("Please sign in to access that page.", "warning")
                return redirect(url_for("login"))
            return fn(*args, **kwargs)

        return wrapper

    def admin_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not getattr(g, "current_user", None):
                flash("Please sign in as an administrator.", "warning")
                return redirect(url_for("login"))
            if g.current_user["role"] != "admin":
                abort(403)
            return fn(*args, **kwargs)

        return wrapper

    # ------------------------------------------------------------------
    # Internal Logging, Notification & Security Score Helpers
    # ------------------------------------------------------------------
    def _audit(
        action: str,
        target: str = "",
        details: str = "",
        actor_id: int | None = None,
        actor_username: str | None = None,
    ) -> None:
        user = getattr(g, "current_user", None)
        aid = actor_id if actor_id is not None else (user["id"] if user else None)
        auser = actor_username or (user["username"] if user else "system")
        db = get_db()
        db.execute(
            """
            INSERT INTO audit_logs (actor_user_id, actor_username, action, target, ip_address, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (aid, auser, action, target, _client_ip(), details, utc_iso()),
        )
        db.commit()

    def _notify(
        *,
        user_id: int | None,
        scope: str,
        severity: str,
        title: str,
        message: str,
    ) -> None:
        db = get_db()
        db.execute(
            """
            INSERT INTO notifications (user_id, scope, severity, title, message, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (user_id, scope, severity, title, message, utc_iso()),
        )
        db.commit()

    def _log_event(
        *,
        user: dict[str, Any] | None,
        username: str,
        auth_method: str,
        status: str,
        risk: dict[str, Any],
        suspicious_details: str,
        ctx: dict[str, str] | None = None,
        force_suspicious: bool = False,
    ) -> None:
        context = ctx or _device_ctx()
        rule_checks = risk.get("rule_checks") or {}
        is_unusual_loc = int(
            any(r.get("code") == "UNUSUAL_LOCATION" for r in rule_checks.get("rules", []))
        )
        is_susp = 1 if (
            force_suspicious
            or risk.get("risk_level") in ("Medium Risk", "High Risk")
            or rule_checks.get("policy_level") == "High"
        ) else 0

        db = get_db()
        db.execute(
            """
            INSERT INTO login_history (
                user_id, username, full_name, email, ip_address, device_info,
                device_signature, approx_location, country_code, is_unusual_location,
                fingerprint_hash, auth_method, status, risk_level, risk_score,
                ml_risk_level, ml_risk_score, risk_probabilities, risk_explanation,
                rule_checks_json, suspicious_details, is_suspicious, is_demo_seed, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                user["id"] if user else None,
                username,
                user["full_name"] if user else "Unknown Account",
                user["email"] if user else None,
                context["ip_address"],
                context["device_info"],
                context["device_signature"],
                context["approx_location"],
                context["country_code"],
                is_unusual_loc,
                context["fingerprint_hash"],
                auth_method,
                status,
                risk.get("risk_level", "Low Risk"),
                float(risk.get("risk_score", 0.0)),
                risk.get("risk_level", "Low Risk"),
                float(risk.get("risk_score", 0.0)),
                json.dumps(risk.get("probabilities", {})),
                risk.get("explanation", ""),
                json.dumps(rule_checks),
                suspicious_details,
                is_susp,
                utc_iso(),
            ),
        )
        db.commit()

        if is_susp and risk.get("risk_level") == "High Risk":
            _notify(
                user_id=None,
                scope="admin",
                severity="danger",
                title=f"High-Risk Login Alert: {username}",
                message=f"{status} from {context['approx_location']} ({context['ip_address']}, {context['device_info']}). ML score: {risk.get('risk_score')}/100.",
            )
            if user:
                _notify(
                    user_id=int(user["id"]),
                    scope="user",
                    severity="warning",
                    title="Unusual Login Attempt Detected",
                    message=f"Activity from {context['device_info']} ({context['approx_location']}) scored {risk.get('risk_score')}/100. If this wasn't you, change your password and log out of all devices.",
                )

    def _compute_personal_security_score(user: dict[str, Any]) -> dict[str, Any]:
        """Transparent rule-based posture checklist (0-100) for the User Dashboard."""
        db = get_db()
        uid = int(user["id"])
        score = 25  # baseline for strong hashed password + email OTP
        factors: list[dict[str, Any]] = [
            {"label": "Hashed Password & Email OTP", "points": 25, "max": 25, "ok": True},
        ]

        face_ok = bool(user.get("face_enrolled"))
        score += 20 if face_ok else 0
        factors.append({"label": "Face Verification Enrolled (OpenCV)", "points": 20 if face_ok else 0, "max": 20, "ok": face_ok})

        totp_ok = bool(user.get("totp_enabled"))
        score += 25 if totp_ok else 0
        factors.append({"label": "QR Authenticator App (TOTP)", "points": 25 if totp_ok else 0, "max": 25, "ok": totp_ok})

        unused_codes = int(
            db.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used = 0", (uid,)).fetchone()[0]
        )
        codes_ok = unused_codes >= 4
        pts = 15 if codes_ok else (8 if unused_codes > 0 else 0)
        score += pts
        factors.append({"label": f"Backup Recovery Codes ({unused_codes} left)", "points": pts, "max": 15, "ok": codes_ok})

        week_ago = utc_iso(utc_now() - timedelta(days=7))
        recent_high = int(
            db.execute(
                "SELECT COUNT(*) FROM login_history WHERE user_id = ? AND created_at >= ? AND risk_level = 'High Risk'",
                (uid, week_ago),
            ).fetchone()[0]
        )
        no_threats = recent_high == 0
        t_pts = 15 if no_threats else max(0, 15 - recent_high * 5)
        score += t_pts
        factors.append({"label": f"Account Hygiene ({recent_high} high-risk in 7d)", "points": t_pts, "max": 15, "ok": no_threats})

        score = max(0, min(100, score))
        grade = "Excellent" if score >= 85 else ("Strong" if score >= 65 else ("Moderate" if score >= 45 else "Needs Attention"))
        slug = "low" if score >= 65 else ("medium" if score >= 45 else "high")
        return {"score": score, "grade": grade, "slug": slug, "factors": factors}

    def _create_otp_challenge(user: dict[str, Any], risk: dict[str, Any], ctx: dict[str, str]) -> tuple[int, str, str]:
        db = get_db()
        db.execute("UPDATE otp_challenges SET used = 1 WHERE user_id = ? AND used = 0", (user["id"],))
        otp_code = generate_otp(app.config["OTP_LENGTH"])
        otp_hash = hash_otp(otp_code, app.config["SECRET_KEY"], int(user["id"]))
        now = utc_now()
        expires_at = utc_iso(now + timedelta(seconds=app.config["OTP_EXPIRY_SECONDS"]))

        cur = db.execute(
            """
            INSERT INTO otp_challenges (
                user_id, otp_hash, purpose, expires_at, attempts, max_attempts, used,
                risk_score, risk_level, risk_probabilities, risk_explanation,
                ip_address, device_info, device_signature, created_at
            )
            VALUES (?, ?, 'login', ?, 0, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user["id"], otp_hash, expires_at, app.config["OTP_MAX_ATTEMPTS"],
                float(risk.get("risk_score", 0.0)), risk.get("risk_level", "Low Risk"),
                json.dumps(risk.get("probabilities", {})), risk.get("explanation", ""),
                ctx["ip_address"], ctx["device_info"], ctx["device_signature"], utc_iso(now),
            ),
        )
        db.commit()
        challenge_id = int(cur.lastrowid)
        if app.config["DEMO_MODE"]:
            session["demo_otp_preview"] = {"challenge_id": challenge_id, "code": otp_code}
        return challenge_id, otp_code, expires_at

    def _is_trusted_device(user_id: int, ctx: dict[str, str]) -> bool:
        raw_cookie = request.cookies.get(app.config["TRUSTED_DEVICE_COOKIE_NAME"])
        if not raw_cookie:
            return False
        tok_hash = hash_token(raw_cookie, app.config["SECRET_KEY"], context="trusted_device")
        row = get_db().execute(
            """
            SELECT id, expires_at, fingerprint_hash
            FROM trusted_devices
            WHERE user_id = ? AND token_hash = ? AND revoked = 0
            """,
            (user_id, tok_hash),
        ).fetchone()
        if not row:
            return False
        exp = parse_iso(row["expires_at"])
        if not exp or exp <= utc_now():
            return False
        if row["fingerprint_hash"] and row["fingerprint_hash"] != ctx["fingerprint_hash"]:
            return False
        get_db().execute(
            "UPDATE trusted_devices SET last_used_at = ? WHERE id = ?",
            (utc_iso(), row["id"]),
        )
        get_db().commit()
        return True

    def _issue_trusted_device_cookie(response: Response, user_id: int, ctx: dict[str, str]) -> None:
        raw_token = generate_token(32)
        tok_hash = hash_token(raw_token, app.config["SECRET_KEY"], context="trusted_device")
        now = utc_now()
        expires = now + timedelta(days=app.config["TRUSTED_DEVICE_DAYS"])
        db = get_db()
        db.execute(
            """
            INSERT INTO trusted_devices
            (user_id, token_hash, device_label, device_signature, fingerprint_hash,
             ip_address, approx_location, expires_at, created_at, last_used_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                user_id, tok_hash, ctx["device_info"], ctx["device_signature"],
                ctx["fingerprint_hash"], ctx["ip_address"], ctx["approx_location"],
                utc_iso(expires), utc_iso(now), utc_iso(now),
            ),
        )
        db.commit()
        response.set_cookie(
            app.config["TRUSTED_DEVICE_COOKIE_NAME"],
            raw_token,
            max_age=app.config["TRUSTED_DEVICE_DAYS"] * 86400,
            httponly=True,
            samesite="Lax",
            secure=app.config["SESSION_COOKIE_SECURE"],
        )

    def _complete_authenticated_login(
        user: dict[str, Any],
        auth_method: str,
        risk: dict[str, Any],
        ctx: dict[str, str],
        details: str,
        remember_device: bool = False,
        redirect_url: str | None = None,
    ) -> Response:
        db = get_db()
        now_iso = utc_iso()
        rate_key = f"{ctx['ip_address']}:{user['username'].lower()}"
        reset_rate_limit(db, rate_key)
        db.execute("DELETE FROM face_attempts WHERE user_id = ?", (user["id"],))

        # Reset lockout/failure streak on verified login
        db.execute(
            "UPDATE users SET last_login_at = ?, failed_streak = 0, locked_until = NULL WHERE id = ?",
            (now_iso, user["id"]),
        )
        db.execute(
            """
            INSERT INTO known_contexts (
                user_id, ip_address, device_signature, device_label,
                approx_location, country_code, fingerprint_hash, first_seen_at, last_seen_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, ip_address, device_signature)
            DO UPDATE SET last_seen_at = excluded.last_seen_at,
                          device_label = excluded.device_label,
                          approx_location = excluded.approx_location,
                          country_code = excluded.country_code,
                          fingerprint_hash = excluded.fingerprint_hash
            """,
            (
                user["id"], ctx["ip_address"], ctx["device_signature"], ctx["device_info"],
                ctx["approx_location"], ctx["country_code"], ctx["fingerprint_hash"],
                now_iso, now_iso,
            ),
        )

        # Register active session row
        raw_sess_tok = generate_token(24)
        sess_hash = hash_token(raw_sess_tok, app.config["SECRET_KEY"], context="session")
        db.execute(
            """
            INSERT INTO active_sessions
            (user_id, session_token_hash, device_label, fingerprint_hash, ip_address, approx_location, created_at, last_seen_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                user["id"], sess_hash, ctx["device_info"], ctx["fingerprint_hash"],
                ctx["ip_address"], ctx["approx_location"], now_iso, now_iso,
            ),
        )
        db.commit()

        _log_event(
            user=user, username=user["username"], auth_method=auth_method,
            status="SUCCESS", risk=risk, suspicious_details=details, ctx=ctx,
        )
        _audit(
            action="LOGIN_SUCCESS",
            target=user["username"],
            details=f"Verified via {auth_method} from {ctx['approx_location']} (ML score: {risk.get('risk_score')}).",
            actor_id=int(user["id"]),
            actor_username=user["username"],
        )

        user_fresh = db.execute("SELECT session_version FROM users WHERE id = ?", (user["id"],)).fetchone()
        session.clear()
        session.permanent = True
        session["authenticated"] = True
        session["user_id"] = int(user["id"])
        session["role"] = user["role"]
        session["session_version"] = int(user_fresh["session_version"]) if user_fresh else 1
        session["active_session_hash"] = sess_hash
        session["last_risk"] = {
            "risk_level": risk.get("risk_level", "Low Risk"),
            "risk_score": risk.get("risk_score", 0.0),
            "probabilities": risk.get("probabilities", {}),
            "explanation": risk.get("explanation", ""),
            "rule_checks": risk.get("rule_checks", {}),
            "auth_method": auth_method,
            "approx_location": ctx["approx_location"],
        }

        dest = redirect_url or (url_for("admin_dashboard") if user["role"] == "admin" else url_for("dashboard"))
        resp = make_response(redirect(dest))
        if remember_device:
            _issue_trusted_device_cookie(resp, int(user["id"]), ctx)
            _audit("TRUSTED_DEVICE_ADDED", user["username"], f"Trusted {ctx['device_info']} for {app.config['TRUSTED_DEVICE_DAYS']} days.", int(user["id"]), user["username"])
        return resp

    def _get_pending_user() -> dict[str, Any] | None:
        pending_id = session.get("pending_user_id")
        if not pending_id:
            return None
        row = get_db().execute(
            """
            SELECT id, full_name, email, username, role, face_enrolled,
                   face_enrolled_at, totp_enabled, totp_secret_enc
            FROM users
            WHERE id = ? AND is_active = 1
            """,
            (pending_id,),
        ).fetchone()
        return dict(row) if row else None

    def _get_available_methods(user: dict[str, Any]) -> dict[str, Any]:
        unused_recovery = int(
            get_db().execute(
                "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used = 0",
                (user["id"],),
            ).fetchone()[0]
        )
        return {
            "otp": True,
            "face": bool(user.get("face_enrolled")),
            "totp": bool(user.get("totp_enabled")),
            "recovery": unused_recovery > 0,
            "recovery_count": unused_recovery,
        }

    # ------------------------------------------------------------------
    # Public & Authentication Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if getattr(g, "current_user", None):
            return redirect(url_for("admin_dashboard" if g.current_user["role"] == "admin" else "dashboard"))
        return render_template("index.html", metrics=risk_engine.get_metrics())

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if getattr(g, "current_user", None):
            return redirect(url_for("dashboard"))

        form_data = {"full_name": "", "email": "", "username": ""}
        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")
            form_data = {"full_name": full_name, "email": email, "username": username}

            errors = validate_registration(full_name, email, username, password, confirm_password)
            db = get_db()
            if not errors:
                existing = db.execute(
                    "SELECT email, username FROM users WHERE LOWER(email) = ? OR LOWER(username) = ?",
                    (email, username.lower()),
                ).fetchone()
                if existing:
                    if existing["email"].lower() == email:
                        errors.append("An account with that email address already exists.")
                    if existing["username"].lower() == username.lower():
                        errors.append("That username is already taken. Please choose another.")

            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("register.html", form_data=form_data), 400

            ctx = _device_ctx()
            now_iso = utc_iso()
            cur = db.execute(
                """
                INSERT INTO users (full_name, email, username, password_hash, role, password_changed_at, created_at)
                VALUES (?, ?, ?, ?, 'user', ?, ?)
                """,
                (full_name, email, username, hash_password(password), now_iso, now_iso),
            )
            new_uid = int(cur.lastrowid)
            db.execute(
                """
                INSERT OR IGNORE INTO known_contexts
                (user_id, ip_address, device_signature, device_label, approx_location, country_code, fingerprint_hash, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_uid, ctx["ip_address"], ctx["device_signature"], ctx["device_info"],
                    ctx["approx_location"], ctx["country_code"], ctx["fingerprint_hash"],
                    now_iso, now_iso,
                ),
            )
            db.commit()

            _notify(
                user_id=new_uid, scope="user", severity="success",
                title="Welcome to SentinelMFA v2",
                message="Your account is protected with Email OTP. Visit Security Center to add QR TOTP, Face Verification, and Backup Recovery Codes!",
            )
            _audit("USER_REGISTERED", username, f"New account created from {ctx['approx_location']}.", new_uid, username)
            flash("Account created successfully! Please sign in to verify your identity.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form_data=form_data)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if getattr(g, "current_user", None):
            return redirect(url_for("admin_dashboard" if g.current_user["role"] == "admin" else "dashboard"))

        if request.method == "POST":
            identifier = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            preferred_mfa = request.form.get("mfa_method", "auto")

            ctx = _device_ctx()
            rate_key = f"{ctx['ip_address']}:{identifier.lower()}"
            db = get_db()

            # Check DB-backed rate limit
            allowed, retry_after = check_rate_limit(
                db, rate_key,
                app.config["RATE_LIMIT_MAX_FAILURES"],
                app.config["RATE_LIMIT_WINDOW_SECONDS"],
            )
            row = db.execute(
                """
                SELECT id, full_name, email, username, password_hash, role,
                       face_enrolled, totp_enabled, totp_secret_enc,
                       locked_until, failed_streak, is_active
                FROM users
                WHERE (LOWER(username) = ? OR LOWER(email) = ?)
                """,
                (identifier.lower(), identifier.lower()),
            ).fetchone()

            # Check account active status
            if row and int(row["is_active"]) == 0:
                flash("This account has been deactivated by an administrator.", "danger")
                return render_template("login.html", username=identifier), 403

            # Check account-level lockout
            acct_locked = False
            acct_retry = 0
            if row and row["locked_until"]:
                lu = parse_iso(row["locked_until"])
                if lu and lu > utc_now():
                    acct_locked = True
                    acct_retry = int((lu - utc_now()).total_seconds()) + 1

            if not allowed or acct_locked:
                wait_sec = max(retry_after, acct_retry)
                u_dict = dict(row) if row else None
                features, _ = risk_engine.extract_login_features(
                    db, u_dict["id"] if u_dict else None, ctx["ip_address"], ctx["device_signature"]
                )
                features["failed_attempts_recent"] = max(int(features["failed_attempts_recent"]), app.config["RATE_LIMIT_MAX_FAILURES"])
                features["is_rapid_retry"] = 1
                risk = risk_engine.predict(features)
                _log_event(
                    user=u_dict, username=identifier or "unknown", auth_method="PASSWORD",
                    status="ACCOUNT_LOCKED" if acct_locked else "RATE_LIMITED",
                    risk=risk,
                    suspicious_details=f"Temporary lockout active ({wait_sec}s left) after repeated failures.",
                    ctx=ctx, force_suspicious=True,
                )
                mins = max(1, (wait_sec + 59) // 60)
                flash(
                    f"Account temporarily locked after repeated failures. Wait {mins} min(s) or use Account Recovery below.",
                    "danger",
                )
                return render_template("login.html", username=identifier, show_recovery_link=True), 429

            if not identifier or not password:
                flash("Please enter both your username (or email) and password.", "warning")
                return render_template("login.html", username=identifier), 400

            if not row or not verify_password(row["password_hash"], password):
                failures, locked_for = record_rate_limit_failure(
                    db, rate_key,
                    app.config["RATE_LIMIT_MAX_FAILURES"],
                    app.config["RATE_LIMIT_WINDOW_SECONDS"],
                )
                if row:
                    new_streak = int(row["failed_streak"] or 0) + 1
                    locked_until_val = None
                    if new_streak >= app.config["RATE_LIMIT_MAX_FAILURES"]:
                        locked_until_val = utc_iso(utc_now() + timedelta(minutes=app.config["ACCOUNT_LOCKOUT_MINUTES"]))
                    db.execute(
                        "UPDATE users SET failed_streak = ?, locked_until = ? WHERE id = ?",
                        (new_streak, locked_until_val, row["id"]),
                    )
                    db.commit()
                    if locked_until_val:
                        _audit("ACCOUNT_LOCKED", row["username"], f"Locked for {app.config['ACCOUNT_LOCKOUT_MINUTES']}m after {new_streak} failed logins.", int(row["id"]), row["username"])
                        _notify(
                            user_id=None, scope="admin", severity="danger",
                            title=f"Account Locked: {row['username']}",
                            message=f"Brute-force protection locked {row['username']} after {new_streak} failed password attempts.",
                        )

                u_dict = dict(row) if row else None
                features, _ = risk_engine.extract_login_features(
                    db, u_dict["id"] if u_dict else None, ctx["ip_address"], ctx["device_signature"]
                )
                features["failed_attempts_recent"] = max(int(features["failed_attempts_recent"]) + 1, failures)
                risk = risk_engine.predict(features)
                detail = (
                    f"Invalid password (attempt {failures} of {app.config['RATE_LIMIT_MAX_FAILURES']})."
                    if row else f"Unknown username '{identifier[:30]}'."
                )
                if locked_for:
                    detail += " Temporary brute-force lockout triggered."
                _log_event(
                    user=u_dict, username=row["username"] if row else identifier[:30],
                    auth_method="PASSWORD", status="FAILED_PASSWORD", risk=risk,
                    suspicious_details=detail, ctx=ctx, force_suspicious=(failures >= 3),
                )
                remaining = max(0, app.config["RATE_LIMIT_MAX_FAILURES"] - failures)
                if locked_for:
                    flash("Maximum password failures reached. Account locked for 10 minutes — use Account Recovery to unlock.", "danger")
                    return render_template("login.html", username=identifier, show_recovery_link=True), 429
                flash(f"Invalid username or password. ({remaining} attempt(s) left before lockout.)", "danger")
                return render_template("login.html", username=identifier), 401

            # Password valid! Run real ML prediction + separate rule-based checks.
            user = dict(row)
            features, loc_info = risk_engine.extract_login_features(
                db, user["id"], ctx["ip_address"], ctx["device_signature"]
            )
            risk = risk_engine.predict(features)

            # Check Remember Trusted Device cookie (ONLY allowed when ML risk is Low Risk & rules Normal!)
            if (
                preferred_mfa == "auto"
                and risk["risk_level"] == "Low Risk"
                and risk["rule_checks"]["policy_level"] == "Normal"
                and _is_trusted_device(int(user["id"]), ctx)
            ):
                flash(f"Welcome back, {user['full_name']}! Recognized trusted device.", "success")
                return _complete_authenticated_login(
                    user=user,
                    auth_method="PASSWORD+TRUSTED_DEVICE",
                    risk=risk,
                    ctx=ctx,
                    details="Signed in using valid trusted device token + Low Risk ML score.",
                    remember_device=False,
                )

            # Never auto-block solely from AI prediction — proceed to MFA verification!
            session.clear()
            session["pending_user_id"] = int(user["id"])
            session["pending_risk"] = {
                "risk_level": risk["risk_level"],
                "risk_score": risk["risk_score"],
                "probabilities": risk["probabilities"],
                "top_factors": risk["top_factors"],
                "explanation": risk["explanation"],
                "is_ml_prediction": risk["is_ml_prediction"],
                "model_name": risk["model_name"],
                "rule_checks": risk["rule_checks"],
            }
            session["pending_context"] = ctx

            # Route to chosen/best second factor
            if preferred_mfa == "totp" and user["totp_enabled"]:
                flash("Password verified! Enter the 6-digit code from your Authenticator app.", "info")
                return redirect(url_for("mfa_totp"))
            if preferred_mfa == "face" and user["face_enrolled"]:
                db.execute(
                    """
                    INSERT INTO face_attempts (user_id, attempts, max_attempts, updated_at)
                    VALUES (?, 0, ?, ?)
                    ON CONFLICT(user_id) DO UPDATE SET attempts = 0, updated_at = excluded.updated_at
                    """,
                    (user["id"], app.config["FACE_MAX_ATTEMPTS"], utc_iso()),
                )
                db.commit()
                flash("Password verified! Complete Face Verification or switch to another factor.", "info")
                return redirect(url_for("mfa_face"))
            if preferred_mfa == "recovery":
                return redirect(url_for("mfa_recovery"))
            if preferred_mfa == "auto":
                if user["face_enrolled"]:
                    db.execute(
                        """
                        INSERT INTO face_attempts (user_id, attempts, max_attempts, updated_at)
                        VALUES (?, 0, ?, ?)
                        ON CONFLICT(user_id) DO UPDATE SET attempts = 0, updated_at = excluded.updated_at
                        """,
                        (user["id"], app.config["FACE_MAX_ATTEMPTS"], utc_iso()),
                    )
                    db.commit()
                    return redirect(url_for("mfa_face"))
                if user["totp_enabled"]:
                    return redirect(url_for("mfa_totp"))

            _create_otp_challenge(user, risk, ctx)
            flash("Password verified! Enter the 6-digit Email OTP to finish signing in.", "info")
            return redirect(url_for("mfa_otp"))

        return render_template("login.html", username="", show_recovery_link=False)

    # ------------------------------------------------------------------
    # Account Lockout Self-Service Recovery (Simulated Local Email Link)
    # ------------------------------------------------------------------
    @app.route("/account/recover", methods=["GET", "POST"])
    def account_recover():
        demo_recovery_url = None
        if request.method == "POST":
            identifier = request.form.get("identifier", "").strip().lower()
            db = get_db()
            row = db.execute(
                "SELECT id, username, email FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
                (identifier, identifier),
            ).fetchone()
            if row:
                raw_tok = generate_token(24)
                tok_hash = hash_token(raw_tok, app.config["SECRET_KEY"], context="acct_recovery")
                expires = utc_iso(utc_now() + timedelta(seconds=app.config["RECOVERY_TOKEN_EXPIRY_SECONDS"]))
                db.execute("UPDATE account_recovery_tokens SET used = 1 WHERE user_id = ? AND used = 0", (row["id"],))
                db.execute(
                    "INSERT INTO account_recovery_tokens (user_id, token_hash, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
                    (row["id"], tok_hash, expires, utc_iso()),
                )
                db.commit()
                _audit("RECOVERY_TOKEN_ISSUED", row["username"], "Self-service account unlock link generated.", int(row["id"]), row["username"])
                if app.config["DEMO_MODE"]:
                    demo_recovery_url = url_for("account_recover_token", token=raw_tok, _external=False)
            flash("If a matching account exists, an unlock link has been generated (valid for 10 minutes).", "info")
        return render_template("account_recover.html", demo_recovery_url=demo_recovery_url)

    @app.route("/account/recover/<token>", methods=["GET", "POST"])
    def account_recover_token(token: str):
        db = get_db()
        tok_hash = hash_token(token, app.config["SECRET_KEY"], context="acct_recovery")
        row = db.execute(
            """
            SELECT r.id, r.user_id, r.expires_at, r.used, u.username, u.email
            FROM account_recovery_tokens r
            JOIN users u ON u.id = r.user_id
            WHERE r.token_hash = ?
            """,
            (tok_hash,),
        ).fetchone()
        if not row or int(row["used"]) == 1 or (parse_iso(row["expires_at"]) or utc_now()) <= utc_now():
            flash("This recovery link is invalid or expired. Please request a new one.", "danger")
            return redirect(url_for("account_recover"))

        if request.method == "POST":
            db.execute("UPDATE account_recovery_tokens SET used = 1 WHERE id = ?", (row["id"],))
            db.execute("UPDATE users SET locked_until = NULL, failed_streak = 0 WHERE id = ?", (row["user_id"],))
            db.execute("DELETE FROM rate_limits WHERE rate_key LIKE ?", (f"%:{row['username'].lower()}",))
            db.commit()
            _audit("ACCOUNT_UNLOCKED", row["username"], "Unlocked via self-service recovery token.", int(row["user_id"]), row["username"])
            _notify(user_id=int(row["user_id"]), scope="user", severity="success", title="Account Unlocked", message="Your account lockout was cleared via recovery link.")
            flash("Your account has been unlocked! You can now sign in.", "success")
            return redirect(url_for("login"))

        return render_template("account_recover_confirm.html", target_user=row["username"], token=token)

    # ------------------------------------------------------------------
    # Multi-Factor Challenges (OTP, Face, QR TOTP, Recovery Codes)
    # ------------------------------------------------------------------
    @app.route("/mfa/otp", methods=["GET", "POST"])
    def mfa_otp():
        user = _get_pending_user()
        if not user:
            flash("Your login session expired. Please sign in again.", "warning")
            return redirect(url_for("login"))

        db = get_db()
        pending_risk = session.get("pending_risk", {"risk_level": "Low Risk", "risk_score": 0.0, "probabilities": {}, "explanation": "", "rule_checks": {}})
        ctx = session.get("pending_context") or _device_ctx()

        challenge = db.execute(
            "SELECT * FROM otp_challenges WHERE user_id = ? AND used = 0 ORDER BY id DESC LIMIT 1",
            (user["id"],),
        ).fetchone()
        if not challenge:
            _create_otp_challenge(user, pending_risk, ctx)
            challenge = db.execute(
                "SELECT * FROM otp_challenges WHERE user_id = ? AND used = 0 ORDER BY id DESC LIMIT 1",
                (user["id"],),
            ).fetchone()

        now = utc_now()
        expires_dt = parse_iso(challenge["expires_at"]) or now
        remaining_seconds = max(0, int((expires_dt - now).total_seconds()))
        attempts_left = max(0, int(challenge["max_attempts"]) - int(challenge["attempts"]))

        if request.method == "POST":
            code = request.form.get("otp_code", "").strip()
            remember = request.form.get("remember_device") == "1"

            if remaining_seconds <= 0:
                db.execute("UPDATE otp_challenges SET used = 1 WHERE id = ?", (challenge["id"],))
                db.commit()
                session.pop("demo_otp_preview", None)
                _log_event(
                    user=user, username=user["username"], auth_method="PASSWORD+OTP",
                    status="OTP_EXPIRED", risk=pending_risk,
                    suspicious_details="Email OTP attempted after 2-minute expiration.", ctx=ctx,
                )
                flash("This OTP has expired after 2 minutes. Click 'Resend OTP' for a new code.", "warning")
                return redirect(url_for("mfa_otp"))

            if not code.isdigit() or len(code) != app.config["OTP_LENGTH"]:
                flash(f"Please enter a valid {app.config['OTP_LENGTH']}-digit numeric OTP.", "warning")
            elif verify_otp_hash(challenge["otp_hash"], code, app.config["SECRET_KEY"], int(user["id"])):
                db.execute("UPDATE otp_challenges SET used = 1 WHERE id = ?", (challenge["id"],))
                db.commit()
                session.pop("demo_otp_preview", None)
                flash(f"Welcome back, {user['full_name']}! Multi-factor login successful.", "success")
                return _complete_authenticated_login(
                    user=user, auth_method="PASSWORD+OTP", risk=pending_risk, ctx=ctx,
                    details=(
                        "Verified via Password + Email OTP. "
                        + ("Flagged for review (High Risk — not auto-blocked)." if pending_risk["risk_level"] == "High Risk" else "Standard MFA verification completed.")
                    ),
                    remember_device=remember,
                )
            else:
                new_attempts = int(challenge["attempts"]) + 1
                attempts_left = max(0, int(challenge["max_attempts"]) - new_attempts)
                if new_attempts >= int(challenge["max_attempts"]):
                    db.execute("UPDATE otp_challenges SET attempts = ?, used = 1 WHERE id = ?", (new_attempts, challenge["id"]))
                    db.commit()
                    _log_event(
                        user=user, username=user["username"], auth_method="PASSWORD+OTP",
                        status="OTP_LOCKED", risk=pending_risk,
                        suspicious_details=f"OTP challenge invalidated after {challenge['max_attempts']} invalid attempts.",
                        ctx=ctx, force_suspicious=True,
                    )
                    session.clear()
                    flash(f"Maximum OTP attempts ({challenge['max_attempts']}) exceeded. Please sign in again.", "danger")
                    return redirect(url_for("login"))
                db.execute("UPDATE otp_challenges SET attempts = ? WHERE id = ?", (new_attempts, challenge["id"]))
                db.commit()
                _log_event(
                    user=user, username=user["username"], auth_method="PASSWORD+OTP",
                    status="FAILED_OTP", risk=pending_risk,
                    suspicious_details=f"Incorrect OTP entered (attempt {new_attempts} of {challenge['max_attempts']}).",
                    ctx=ctx,
                )
                flash(f"Incorrect OTP code. You have {attempts_left} attempt(s) remaining.", "danger")

        demo_code = None
        if app.config["DEMO_MODE"]:
            preview = session.get("demo_otp_preview")
            if preview and preview.get("challenge_id") == challenge["id"]:
                demo_code = preview.get("code")

        return render_template(
            "mfa_otp.html",
            pending_user=user,
            risk=pending_risk,
            methods=_get_available_methods(user),
            remaining_seconds=remaining_seconds,
            attempts_left=attempts_left,
            max_attempts=int(challenge["max_attempts"]),
            demo_otp_code=demo_code,
            expired=(remaining_seconds <= 0),
        )

    @app.route("/mfa/otp/resend", methods=["POST"])
    def mfa_otp_resend():
        user = _get_pending_user()
        if not user:
            flash("Please sign in again to request an OTP.", "warning")
            return redirect(url_for("login"))

        db = get_db()
        last_challenge = db.execute(
            "SELECT created_at FROM otp_challenges WHERE user_id = ? ORDER BY id DESC LIMIT 1",
            (user["id"],),
        ).fetchone()
        cooldown = app.config["OTP_RESEND_COOLDOWN_SECONDS"]
        if last_challenge and cooldown > 0:
            created = parse_iso(last_challenge["created_at"])
            if created and (utc_now() - created).total_seconds() < cooldown:
                wait = int(cooldown - (utc_now() - created).total_seconds()) + 1
                flash(f"Please wait {wait} seconds before requesting a new OTP.", "warning")
                return redirect(url_for("mfa_otp"))

        ctx = session.get("pending_context") or _device_ctx()
        risk = session.get("pending_risk", {"risk_level": "Low Risk", "risk_score": 0.0})
        _create_otp_challenge(user, risk, ctx)
        flash("A new 6-digit Email OTP has been generated (valid for 2 minutes).", "success")
        return redirect(url_for("mfa_otp"))

    @app.route("/mfa/face")
    def mfa_face():
        user = _get_pending_user()
        if not user:
            flash("Your login session expired. Please sign in again.", "warning")
            return redirect(url_for("login"))
        if not user["face_enrolled"]:
            flash("No face profile enrolled. Switching to Email OTP.", "info")
            return redirect(url_for("mfa_otp"))

        row = get_db().execute("SELECT attempts, max_attempts FROM face_attempts WHERE user_id = ?", (user["id"],)).fetchone()
        attempts_left = max(0, int(row["max_attempts"]) - int(row["attempts"])) if row else app.config["FACE_MAX_ATTEMPTS"]
        return render_template(
            "mfa_face.html",
            pending_user=user,
            risk=session.get("pending_risk", {"risk_level": "Low Risk", "risk_score": 0.0}),
            methods=_get_available_methods(user),
            attempts_left=attempts_left,
            max_attempts=app.config["FACE_MAX_ATTEMPTS"],
            threshold_pct=int(app.config["FACE_MATCH_THRESHOLD"] * 100),
        )

    @app.route("/api/face/verify", methods=["POST"])
    def api_face_verify():
        user = _get_pending_user()
        if not user:
            return jsonify({"ok": False, "message": "Login session expired.", "redirect": url_for("login")}), 401

        payload = request.get_json(silent=True) or {}
        image_data = payload.get("image", "")
        remember = bool(payload.get("remember_device"))
        ctx = session.get("pending_context") or _device_ctx()
        risk = session.get("pending_risk", {"risk_level": "Low Risk", "risk_score": 0.0, "probabilities": {}, "explanation": "", "rule_checks": {}})

        result = verify_face_image(
            user_id=int(user["id"]),
            data_url=image_data,
            faces_dir=app.config["FACES_PATH"],
            threshold=app.config["FACE_MATCH_THRESHOLD"],
            target_size=app.config["FACE_IMAGE_SIZE"],
            max_bytes=app.config["FACE_MAX_UPLOAD_BYTES"],
        )

        if result["verified"]:
            dest = url_for("admin_dashboard" if user["role"] == "admin" else "dashboard")
            login_resp = _complete_authenticated_login(
                user=user, auth_method="PASSWORD+FACE", risk=risk, ctx=ctx,
                details=f"Face matched ({result['similarity_pct']}% similarity). {LIVENESS_DISCLAIMER}",
                remember_device=remember, redirect_url=dest,
            )
            json_resp = make_response(jsonify({"ok": True, **result, "redirect": dest}))
            # Transfer any trusted device cookie issued by _complete_authenticated_login
            for cookie_hdr in login_resp.headers.getlist("Set-Cookie"):
                if cookie_hdr.startswith(app.config["TRUSTED_DEVICE_COOKIE_NAME"] + "="):
                    json_resp.headers.add("Set-Cookie", cookie_hdr)
            return json_resp

        if result.get("face_detected"):
            db = get_db()
            row = db.execute("SELECT attempts, max_attempts FROM face_attempts WHERE user_id = ?", (user["id"],)).fetchone()
            attempts = (int(row["attempts"]) + 1) if row else 1
            max_att = int(row["max_attempts"]) if row else app.config["FACE_MAX_ATTEMPTS"]
            db.execute(
                """
                INSERT INTO face_attempts (user_id, attempts, max_attempts, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET attempts = excluded.attempts, updated_at = excluded.updated_at
                """,
                (user["id"], attempts, max_att, utc_iso()),
            )
            db.commit()
            _log_event(
                user=user, username=user["username"], auth_method="PASSWORD+FACE",
                status="FAILED_FACE", risk=risk,
                suspicious_details=f"Face mismatch ({result.get('similarity_pct', 0)}% similarity, attempt {attempts} of {max_att}).",
                ctx=ctx,
            )
            attempts_left = max(0, max_att - attempts)
            if attempts_left <= 0:
                _create_otp_challenge(user, risk, ctx)
                return jsonify({
                    "ok": False, **result, "attempts_left": 0,
                    "message": result["message"] + " Max attempts reached — switching to OTP.",
                    "redirect": url_for("mfa_otp"),
                }), 403
            return jsonify({"ok": False, **result, "attempts_left": attempts_left}), 401

        return jsonify({"ok": False, **result}), 400

    @app.route("/mfa/totp", methods=["GET", "POST"])
    def mfa_totp():
        user = _get_pending_user()
        if not user:
            flash("Your login session expired. Please sign in again.", "warning")
            return redirect(url_for("login"))
        if not user.get("totp_enabled") or not user.get("totp_secret_enc"):
            flash("QR Authenticator App is not enabled yet. Please use OTP instead.", "info")
            return redirect(url_for("mfa_otp"))

        secret = decrypt_secret(user["totp_secret_enc"], app.config["SECRET_KEY"])
        if not secret:
            flash("Authenticator secret could not be read. Please use OTP verification.", "danger")
            return redirect(url_for("mfa_otp"))

        pending_risk = session.get("pending_risk", {"risk_level": "Low Risk", "risk_score": 0.0, "probabilities": {}, "explanation": "", "rule_checks": {}})
        ctx = session.get("pending_context") or _device_ctx()

        if request.method == "POST":
            code = request.form.get("totp_code", "").strip()
            remember = request.form.get("remember_device") == "1"
            if verify_totp_code(secret, code):
                flash(f"Welcome back, {user['full_name']}! Authenticator code verified.", "success")
                return _complete_authenticated_login(
                    user=user, auth_method="PASSWORD+TOTP", risk=pending_risk, ctx=ctx,
                    details="Verified via RFC 6238 QR Authenticator App (TOTP).",
                    remember_device=remember,
                )
            _log_event(
                user=user, username=user["username"], auth_method="PASSWORD+TOTP",
                status="FAILED_TOTP", risk=pending_risk,
                suspicious_details="Incorrect 6-digit TOTP authenticator code submitted.", ctx=ctx,
            )
            flash("Invalid authenticator code. Please try again with the current 6-digit code.", "danger")

        demo_totp_now = get_demo_current_code(secret) if app.config["DEMO_MODE"] else None
        return render_template(
            "mfa_totp.html",
            pending_user=user,
            risk=pending_risk,
            methods=_get_available_methods(user),
            demo_totp_now=demo_totp_now,
        )

    @app.route("/mfa/recovery", methods=["GET", "POST"])
    def mfa_recovery():
        user = _get_pending_user()
        if not user:
            flash("Your login session expired. Please sign in again.", "warning")
            return redirect(url_for("login"))

        pending_risk = session.get("pending_risk", {"risk_level": "Low Risk", "risk_score": 0.0, "probabilities": {}, "explanation": "", "rule_checks": {}})
        ctx = session.get("pending_context") or _device_ctx()

        if request.method == "POST":
            entered = request.form.get("recovery_code", "").strip()
            candidate_hash = hash_recovery_code(entered, app.config["SECRET_KEY"], int(user["id"]))
            db = get_db()
            match = db.execute(
                "SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used = 0",
                (user["id"], candidate_hash),
            ).fetchone()
            if match:
                db.execute(
                    "UPDATE recovery_codes SET used = 1, used_at = ? WHERE id = ?",
                    (utc_iso(), match["id"]),
                )
                db.commit()
                _notify(
                    user_id=int(user["id"]), scope="user", severity="warning",
                    title="Backup Recovery Code Used",
                    message="One of your single-use backup recovery codes was consumed to sign in. Generate new codes if running low.",
                )
                _audit("RECOVERY_CODE_USED", user["username"], f"Used single-use recovery code from {ctx['approx_location']}.", int(user["id"]), user["username"])
                flash("Backup recovery code accepted! Remember this code can only be used once.", "success")
                return _complete_authenticated_login(
                    user=user, auth_method="PASSWORD+RECOVERY_CODE", risk=pending_risk, ctx=ctx,
                    details="Signed in using single-use backup recovery code.",
                    remember_device=False,
                )
            _log_event(
                user=user, username=user["username"], auth_method="PASSWORD+RECOVERY_CODE",
                status="FAILED_RECOVERY", risk=pending_risk,
                suspicious_details="Invalid or already-used backup recovery code submitted.",
                ctx=ctx, force_suspicious=True,
            )
            flash("Invalid or already-used recovery code.", "danger")

        return render_template(
            "mfa_recovery.html",
            pending_user=user,
            risk=pending_risk,
            methods=_get_available_methods(user),
        )

    @app.route("/mfa/switch/<method>", methods=["POST"])
    def mfa_switch(method: str):
        user = _get_pending_user()
        if not user:
            return redirect(url_for("login"))
        ctx = session.get("pending_context") or _device_ctx()
        risk = session.get("pending_risk", {"risk_level": "Low Risk", "risk_score": 0.0})
        if method == "otp":
            _create_otp_challenge(user, risk, ctx)
            flash("Switched to Email OTP verification.", "info")
            return redirect(url_for("mfa_otp"))
        if method == "face" and user["face_enrolled"]:
            return redirect(url_for("mfa_face"))
        if method == "totp" and user["totp_enabled"]:
            return redirect(url_for("mfa_totp"))
        if method == "recovery":
            return redirect(url_for("mfa_recovery"))
        flash("Selected authentication method is not enabled for this account.", "warning")
        return redirect(url_for("mfa_otp"))

    @app.route("/mfa/switch-to-otp", methods=["POST"])
    def mfa_switch_to_otp():
        return mfa_switch("otp")

    @app.route("/mfa/cancel", methods=["POST"])
    def mfa_cancel():
        session.clear()
        flash("Verification canceled.", "info")
        return redirect(url_for("login"))

    @app.route("/logout", methods=["POST"])
    def logout():
        sess_hash = session.get("active_session_hash")
        if sess_hash:
            get_db().execute("UPDATE active_sessions SET revoked = 1 WHERE session_token_hash = ?", (sess_hash,))
            get_db().commit()
        if getattr(g, "current_user", None):
            _audit("LOGOUT", g.current_user["username"], "User signed out securely.")
        session.clear()
        flash("You have been signed out securely.", "success")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Authenticated User Dashboard & Security Center
    # ------------------------------------------------------------------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        uid = int(g.current_user["id"])

        stats_row = db.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) AS success_count,
                SUM(CASE WHEN status LIKE 'FAILED%' OR status IN ('OTP_LOCKED', 'RATE_LIMITED', 'ACCOUNT_LOCKED') THEN 1 ELSE 0 END) AS failed_count,
                SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_count
            FROM login_history WHERE user_id = ?
            """,
            (uid,),
        ).fetchone()

        recent_logs = [dict(r) for r in db.execute(
            "SELECT * FROM login_history WHERE user_id = ? ORDER BY created_at DESC LIMIT 6", (uid,)
        ).fetchall()]

        trusted_devices = [dict(r) for r in db.execute(
            "SELECT * FROM trusted_devices WHERE user_id = ? AND revoked = 0 ORDER BY last_used_at DESC LIMIT 5", (uid,)
        ).fetchall()]

        recent_locations = [dict(r) for r in db.execute(
            """
            SELECT approx_location, country_code, MAX(created_at) AS last_seen, COUNT(*) AS hits
            FROM login_history
            WHERE user_id = ? AND approx_location IS NOT NULL
            GROUP BY approx_location, country_code
            ORDER BY last_seen DESC LIMIT 5
            """,
            (uid,),
        ).fetchall()]

        notifications = [dict(r) for r in db.execute(
            "SELECT * FROM notifications WHERE user_id = ? AND scope = 'user' ORDER BY created_at DESC LIMIT 5",
            (uid,),
        ).fetchall()]

        sec_score = _compute_personal_security_score(g.current_user)
        return render_template(
            "dashboard.html",
            stats=dict(stats_row),
            recent_logs=recent_logs,
            trusted_devices=trusted_devices,
            recent_locations=recent_locations,
            notifications=notifications,
            sec_score=sec_score,
            last_risk=session.get("last_risk"),
        )

    @app.route("/security")
    @login_required
    def security_center():
        db = get_db()
        uid = int(g.current_user["id"])

        # Prepare pending QR setup if user started TOTP enrollment
        qr_data_url = None
        pending_secret = session.get("pending_totp_secret")
        pending_demo_code = None
        if pending_secret and not g.current_user["totp_enabled"]:
            uri = get_totp_uri(pending_secret, g.current_user["username"], "SentinelMFA")
            qr_data_url = generate_qr_data_url(uri)
            if app.config["DEMO_MODE"]:
                pending_demo_code = get_demo_current_code(pending_secret)

        recovery_count = int(db.execute(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used = 0", (uid,)
        ).fetchone()[0])

        trusted_devices = [dict(r) for r in db.execute(
            "SELECT * FROM trusted_devices WHERE user_id = ? AND revoked = 0 ORDER BY last_used_at DESC", (uid,)
        ).fetchall()]

        active_sessions = [dict(r) for r in db.execute(
            "SELECT * FROM active_sessions WHERE user_id = ? AND revoked = 0 ORDER BY last_seen_at DESC LIMIT 10", (uid,)
        ).fetchall()]

        new_codes = session.pop("newly_generated_recovery_codes", None)
        return render_template(
            "security.html",
            sec_score=_compute_personal_security_score(g.current_user),
            qr_data_url=qr_data_url,
            pending_secret=pending_secret,
            pending_demo_code=pending_demo_code,
            recovery_count=recovery_count,
            new_recovery_codes=new_codes,
            trusted_devices=trusted_devices,
            active_sessions=active_sessions,
            current_session_hash=session.get("active_session_hash"),
        )

    @app.route("/security/totp-start", methods=["POST"])
    @login_required
    def totp_start():
        session["pending_totp_secret"] = generate_totp_secret()
        flash("Scan the QR code with your Authenticator app and enter the 6-digit code to activate.", "info")
        return redirect(url_for("security_center"))

    @app.route("/security/totp-confirm", methods=["POST"])
    @login_required
    def totp_confirm():
        secret = session.get("pending_totp_secret")
        code = request.form.get("totp_code", "").strip()
        if not secret:
            flash("Start QR setup first.", "warning")
            return redirect(url_for("security_center"))
        if not verify_totp_code(secret, code):
            flash("Invalid 6-digit code. Please double-check your Authenticator app and retry.", "danger")
            return redirect(url_for("security_center"))

        enc = encrypt_secret(secret, app.config["SECRET_KEY"])
        db = get_db()
        db.execute(
            "UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_enrolled_at = ? WHERE id = ?",
            (enc, utc_iso(), g.current_user["id"]),
        )
        db.commit()
        session.pop("pending_totp_secret", None)
        _audit("TOTP_ENABLED", g.current_user["username"], "Activated QR Authenticator App (RFC 6238 TOTP).")
        _notify(user_id=int(g.current_user["id"]), scope="user", severity="success", title="QR Authenticator Enabled", message="Your account is now protected by time-based 6-digit codes.")
        flash("QR Authenticator App (TOTP) activated successfully!", "success")
        return redirect(url_for("security_center"))

    @app.route("/security/totp-disable", methods=["POST"])
    @login_required
    def totp_disable():
        db = get_db()
        db.execute("UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_enrolled_at = NULL WHERE id = ?", (g.current_user["id"],))
        db.commit()
        session.pop("pending_totp_secret", None)
        _audit("TOTP_DISABLED", g.current_user["username"], "Disabled QR Authenticator App.")
        flash("QR Authenticator App disabled. Your account continues using Email OTP.", "info")
        return redirect(url_for("security_center"))

    @app.route("/security/recovery-codes/generate", methods=["POST"])
    @login_required
    def recovery_codes_generate():
        uid = int(g.current_user["id"])
        codes = generate_recovery_codes(app.config["RECOVERY_CODE_COUNT"])
        now_iso = utc_iso()
        db = get_db()
        db.execute("DELETE FROM recovery_codes WHERE user_id = ?", (uid,))
        db.executemany(
            "INSERT INTO recovery_codes (user_id, code_hash, used, created_at) VALUES (?, ?, 0, ?)",
            [(uid, hash_recovery_code(c, app.config["SECRET_KEY"], uid), now_iso) for c in codes],
        )
        db.commit()
        session["newly_generated_recovery_codes"] = codes
        _audit("RECOVERY_CODES_GENERATED", g.current_user["username"], f"Generated {len(codes)} single-use backup codes.")
        flash(f"Generated {len(codes)} new single-use backup recovery codes. Save them now — they are only shown once!", "success")
        return redirect(url_for("security_center"))

    @app.route("/security/change-password", methods=["POST"])
    @login_required
    def change_password():
        current_pw = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")

        db = get_db()
        row = db.execute("SELECT password_hash FROM users WHERE id = ?", (g.current_user["id"],)).fetchone()
        if not row or not verify_password(row["password_hash"], current_pw):
            flash("Current password is incorrect.", "danger")
            return redirect(url_for("security_center"))

        errs = validate_password_strength(new_pw)
        if new_pw != confirm_pw:
            errs.append("New password and confirmation do not match.")
        if new_pw == current_pw:
            errs.append("New password must be different from your current password.")
        if errs:
            for e in errs:
                flash(e, "danger")
            return redirect(url_for("security_center"))

        db.execute(
            "UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
            (hash_password(new_pw), utc_iso(), g.current_user["id"]),
        )
        db.commit()
        _audit("PASSWORD_CHANGED", g.current_user["username"], "Password updated securely via Security Center.")
        _notify(user_id=int(g.current_user["id"]), scope="user", severity="success", title="Password Updated", message="Your password was changed successfully.")
        flash("Password changed successfully!", "success")
        return redirect(url_for("security_center"))

    @app.route("/security/trusted-devices/revoke/<int:device_id>", methods=["POST"])
    @login_required
    def revoke_trusted_device(device_id: int):
        db = get_db()
        db.execute("UPDATE trusted_devices SET revoked = 1 WHERE id = ? AND user_id = ?", (device_id, g.current_user["id"]))
        db.commit()
        _audit("TRUSTED_DEVICE_REVOKED", g.current_user["username"], f"Revoked trusted device ID {device_id}.")
        flash("Trusted device removed. Future logins from that device will require MFA.", "info")
        return redirect(url_for("security_center"))

    @app.route("/security/logout-all", methods=["POST"])
    @login_required
    def logout_all_devices():
        uid = int(g.current_user["id"])
        uname = g.current_user["username"]
        db = get_db()
        db.execute("UPDATE users SET session_version = session_version + 1 WHERE id = ?", (uid,))
        db.execute("UPDATE active_sessions SET revoked = 1 WHERE user_id = ?", (uid,))
        db.execute("UPDATE trusted_devices SET revoked = 1 WHERE user_id = ?", (uid,))
        db.commit()
        _audit("LOGOUT_ALL_DEVICES", uname, "Invalidated all active sessions and revoked all trusted devices.", uid, uname)
        session.clear()
        resp = make_response(redirect(url_for("login")))
        resp.delete_cookie(app.config["TRUSTED_DEVICE_COOKIE_NAME"])
        flash("Signed out from all devices and revoked all trusted browsers.", "success")
        return resp

    @app.route("/notifications/read/<int:notif_id>", methods=["POST"])
    @login_required
    def mark_notification_read(notif_id: int):
        db = get_db()
        if g.current_user["role"] == "admin":
            db.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND (user_id = ? OR scope = 'admin')", (notif_id, g.current_user["id"]))
        else:
            db.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ? AND scope = 'user'", (notif_id, g.current_user["id"]))
        db.commit()
        return redirect(request.referrer or url_for("dashboard"))

    @app.route("/notifications/read-all", methods=["POST"])
    @login_required
    def mark_all_notifications_read():
        db = get_db()
        if g.current_user["role"] == "admin":
            db.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ? OR scope = 'admin'", (g.current_user["id"],))
        else:
            db.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ? AND scope = 'user'", (g.current_user["id"],))
        db.commit()
        flash("All notifications marked as read.", "info")
        return redirect(request.referrer or url_for("dashboard"))

    # ------------------------------------------------------------------
    # Security Event Timeline
    # ------------------------------------------------------------------
    @app.route("/timeline")
    @login_required
    def timeline():
        db = get_db()
        is_admin = g.current_user["role"] == "admin"
        uid = int(g.current_user["id"])

        events: list[dict[str, Any]] = []
        if is_admin:
            lrows = db.execute("SELECT created_at, username, status, auth_method, risk_level, risk_score, approx_location, suspicious_details FROM login_history ORDER BY created_at DESC LIMIT 25").fetchall()
            arows = db.execute("SELECT created_at, actor_username, action, target, details FROM audit_logs ORDER BY created_at DESC LIMIT 25").fetchall()
        else:
            lrows = db.execute("SELECT created_at, username, status, auth_method, risk_level, risk_score, approx_location, suspicious_details FROM login_history WHERE user_id = ? ORDER BY created_at DESC LIMIT 25", (uid,)).fetchall()
            arows = db.execute("SELECT created_at, actor_username, action, target, details FROM audit_logs WHERE actor_user_id = ? ORDER BY created_at DESC LIMIT 25", (uid,)).fetchall()

        for r in lrows:
            sev = "low" if r["status"] == "SUCCESS" and r["risk_level"] == "Low Risk" else ("high" if r["risk_level"] == "High Risk" or "LOCK" in r["status"] else "medium")
            events.append({
                "ts": r["created_at"],
                "kind": "AUTH",
                "severity": sev,
                "title": f"{r['username']} · {r['status']} ({r['auth_method']})",
                "meta": f"{r['approx_location'] or 'Local'} · ML {r['risk_level']} ({r['risk_score']})",
                "detail": r["suspicious_details"] or "",
            })
        for r in arows:
            events.append({
                "ts": r["created_at"],
                "kind": "AUDIT",
                "severity": "info",
                "title": f"{r['action']} by {r['actor_username']}",
                "meta": f"Target: {r['target'] or 'system'}",
                "detail": r["details"] or "",
            })

        events.sort(key=lambda e: e["ts"] or "", reverse=True)
        return render_template("timeline.html", events=events[:40], is_admin=is_admin)

    # ------------------------------------------------------------------
    # Face Registration (Preserved from v1)
    # ------------------------------------------------------------------
    @app.route("/enroll-face")
    @login_required
    def enroll_face():
        return render_template("enroll_face.html")

    @app.route("/api/face/enroll", methods=["POST"])
    @login_required
    def api_face_enroll():
        payload = request.get_json(silent=True) or {}
        images = payload.get("images")
        if not images and payload.get("image"):
            images = [payload["image"]]
        if not isinstance(images, list) or not images:
            return jsonify({"ok": False, "message": "Please capture at least one face photo."}), 400
        try:
            result = enroll_face_images(
                user_id=int(g.current_user["id"]),
                data_urls=images,
                faces_dir=app.config["FACES_PATH"],
                target_size=app.config["FACE_IMAGE_SIZE"],
                max_bytes=app.config["FACE_MAX_UPLOAD_BYTES"],
            )
        except ValueError as exc:
            return jsonify({"ok": False, "message": str(exc)}), 400
        except Exception:
            return jsonify({"ok": False, "message": "Failed to process face image."}), 500

        db = get_db()
        db.execute(
            "UPDATE users SET face_enrolled = 1, face_template_path = ?, face_enrolled_at = ? WHERE id = ?",
            (result["template_path"], utc_iso(), g.current_user["id"]),
        )
        db.commit()
        _audit("FACE_ENROLLED", g.current_user["username"], f"Enrolled face profile ({result['samples_used']} sample(s)).")
        return jsonify({
            "ok": True,
            "samples_used": result["samples_used"],
            "samples_failed": result["samples_failed"],
            "message": f"Face profile saved using {result['samples_used']} clear sample(s)!",
            "disclaimer": result["disclaimer"],
        })

    @app.route("/api/face/remove", methods=["POST"])
    @login_required
    def api_face_remove():
        uid = int(g.current_user["id"])
        for suffix in (".npy", ".png"):
            p = app.config["FACES_PATH"] / f"user_{uid}{suffix}"
            if p.exists():
                p.unlink()
        db = get_db()
        db.execute("UPDATE users SET face_enrolled = 0, face_template_path = NULL, face_enrolled_at = NULL WHERE id = ?", (uid,))
        db.commit()
        _audit("FACE_REMOVED", g.current_user["username"], "Removed enrolled face profile.")
        flash("Face profile removed.", "info")
        return redirect(url_for("enroll_face"))

    @app.route("/my-face-preview")
    @login_required
    def my_face_preview():
        preview_path = app.config["FACES_PATH"] / f"user_{g.current_user['id']}.png"
        if not preview_path.exists():
            abort(404)
        return send_file(str(preview_path), mimetype="image/png")

    # ------------------------------------------------------------------
    # Login History
    # ------------------------------------------------------------------
    @app.route("/history")
    @login_required
    def history():
        db = get_db()
        is_admin = g.current_user["role"] == "admin"
        risk_filter = request.args.get("risk", "").strip()
        status_filter = request.args.get("status", "").strip()
        search_q = request.args.get("q", "").strip()

        conditions: list[str] = []
        params: list[Any] = []
        if not is_admin:
            conditions.append("user_id = ?")
            params.append(g.current_user["id"])
        if risk_filter in ("Low Risk", "Medium Risk", "High Risk"):
            conditions.append("risk_level = ?")
            params.append(risk_filter)
        if status_filter:
            conditions.append("status = ?")
            params.append(status_filter)
        if search_q:
            like = f"%{search_q}%"
            conditions.append("(username LIKE ? OR ip_address LIKE ? OR device_info LIKE ? OR approx_location LIKE ? OR suspicious_details LIKE ?)")
            params.extend([like, like, like, like, like])

        where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = db.execute(f"SELECT * FROM login_history {where_sql} ORDER BY created_at DESC LIMIT 200", params).fetchall()
        return render_template(
            "history.html",
            logs=[dict(r) for r in rows],
            is_admin=is_admin,
            risk_filter=risk_filter,
            status_filter=status_filter,
            search_q=search_q,
        )

    # ------------------------------------------------------------------
    # Admin Security Operations Center
    # ------------------------------------------------------------------
    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        db = get_db()
        total_users = int(db.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        active_users = int(db.execute("SELECT COUNT(DISTINCT user_id) FROM active_sessions WHERE revoked = 0").fetchone()[0])
        enrolled_faces = int(db.execute("SELECT COUNT(*) FROM users WHERE face_enrolled = 1").fetchone()[0])
        totp_users = int(db.execute("SELECT COUNT(*) FROM users WHERE totp_enabled = 1").fetchone()[0])

        kpi_row = db.execute(
            """
            SELECT
                SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) AS successful_logins,
                SUM(CASE WHEN status IN ('FAILED_PASSWORD', 'FAILED_OTP', 'OTP_LOCKED', 'FAILED_FACE', 'FAILED_TOTP', 'FAILED_RECOVERY', 'RATE_LIMITED', 'ACCOUNT_LOCKED') THEN 1 ELSE 0 END) AS failed_attempts,
                SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_attempts,
                SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END) AS low_risk,
                SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END) AS medium_risk,
                SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) AS high_risk,
                SUM(CASE WHEN auth_method = 'PASSWORD+OTP' AND status = 'SUCCESS' THEN 1 ELSE 0 END) AS otp_success,
                SUM(CASE WHEN auth_method = 'PASSWORD+FACE' AND status = 'SUCCESS' THEN 1 ELSE 0 END) AS face_success,
                SUM(CASE WHEN auth_method = 'PASSWORD+TOTP' AND status = 'SUCCESS' THEN 1 ELSE 0 END) AS totp_success
            FROM login_history
            """
        ).fetchone()

        scores = [float(r[0]) for r in db.execute("SELECT risk_score FROM login_history WHERE risk_score IS NOT NULL").fetchall()]
        risk_stats = {
            "avg": round(statistics.mean(scores), 1) if scores else 0.0,
            "median": round(statistics.median(scores), 1) if scores else 0.0,
            "max": round(max(scores), 1) if scores else 0.0,
            "total_scored": len(scores),
        }

        kpis = {
            "total_users": total_users,
            "active_users": active_users,
            "enrolled_faces": enrolled_faces,
            "totp_users": totp_users,
            "successful_logins": int(kpi_row["successful_logins"] or 0),
            "failed_attempts": int(kpi_row["failed_attempts"] or 0),
            "suspicious_attempts": int(kpi_row["suspicious_attempts"] or 0),
            "low_risk": int(kpi_row["low_risk"] or 0),
            "medium_risk": int(kpi_row["medium_risk"] or 0),
            "high_risk": int(kpi_row["high_risk"] or 0),
            "otp_success": int(kpi_row["otp_success"] or 0),
            "face_success": int(kpi_row["face_success"] or 0),
            "totp_success": int(kpi_row["totp_success"] or 0),
        }

        # 7-day trend
        today = utc_now().date()
        date_keys = [(today - timedelta(days=i)).isoformat() for i in range(6, -1, -1)]
        trend_map = {k: {"label": (today - timedelta(days=6 - idx)).strftime("%b %d"), "success": 0, "failed": 0, "suspicious": 0} for idx, k in enumerate(date_keys)}
        seven_days_ago = utc_iso(datetime(today.year, today.month, today.day, tzinfo=timezone.utc) - timedelta(days=6))
        for r in db.execute("SELECT created_at, status, is_suspicious FROM login_history WHERE created_at >= ?", (seven_days_ago,)).fetchall():
            dk = (r["created_at"] or "")[:10]
            if dk in trend_map:
                if r["status"] == "SUCCESS":
                    trend_map[dk]["success"] += 1
                elif r["status"] in ("FAILED_PASSWORD", "FAILED_OTP", "OTP_LOCKED", "FAILED_FACE", "FAILED_TOTP", "FAILED_RECOVERY", "RATE_LIMITED", "ACCOUNT_LOCKED"):
                    trend_map[dk]["failed"] += 1
                if int(r["is_suspicious"] or 0) == 1:
                    trend_map[dk]["suspicious"] += 1

        # Device & Location breakdown
        device_rows = db.execute(
            "SELECT device_info, COUNT(*) AS cnt FROM login_history GROUP BY device_info ORDER BY cnt DESC LIMIT 6"
        ).fetchall()
        total_dev = sum(int(r["cnt"]) for r in device_rows) or 1
        device_bars = [{"label": r["device_info"], "count": int(r["cnt"]), "importance_pct": round(int(r["cnt"]) * 100 / total_dev, 1)} for r in device_rows]

        loc_rows = db.execute(
            "SELECT COALESCE(approx_location, 'Unknown') AS loc, COUNT(*) AS cnt FROM login_history GROUP BY loc ORDER BY cnt DESC LIMIT 6"
        ).fetchall()
        total_loc = sum(int(r["cnt"]) for r in loc_rows) or 1
        location_bars = [{"label": r["loc"], "count": int(r["cnt"]), "importance_pct": round(int(r["cnt"]) * 100 / total_loc, 1)} for r in loc_rows]

        alerts = [dict(r) for r in db.execute(
            "SELECT * FROM notifications WHERE scope = 'admin' ORDER BY created_at DESC LIMIT 6"
        ).fetchall()]
        recent_logs = [dict(r) for r in db.execute("SELECT * FROM login_history ORDER BY created_at DESC LIMIT 10").fetchall()]

        metrics = risk_engine.get_metrics()
        chart_payload = {
            "trend": [trend_map[k] for k in date_keys],
            "risk_distribution": {"labels": ["Low Risk", "Medium Risk", "High Risk"], "values": [kpis["low_risk"], kpis["medium_risk"], kpis["high_risk"]]},
            "feature_importances": metrics.get("feature_importances", [])[:6],
            "devices": device_bars,
            "locations": location_bars,
        }

        return render_template(
            "admin_dashboard.html",
            kpis=kpis,
            risk_stats=risk_stats,
            alerts=alerts,
            recent_logs=recent_logs,
            metrics=metrics,
            chart_payload=chart_payload,
            model_ready=risk_engine.is_ready,
        )

    @app.route("/admin/users")
    @admin_required
    def admin_users():
        rows = get_db().execute(
            """
            SELECT
                u.id, u.full_name, u.email, u.username, u.role,
                u.face_enrolled, u.totp_enabled, u.is_active,
                u.locked_until, u.failed_streak, u.created_at, u.last_login_at,
                COUNT(h.id) AS total_events,
                SUM(CASE WHEN h.is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_events
            FROM users u
            LEFT JOIN login_history h ON h.user_id = u.id
            GROUP BY u.id
            ORDER BY u.created_at DESC
            """
        ).fetchall()
        now = utc_now()
        users = []
        for r in rows:
            d = dict(r)
            lu = parse_iso(d.get("locked_until"))
            d["is_locked"] = bool(lu and lu > now)
            users.append(d)
        return render_template("admin_users.html", users=users)

    @app.route("/admin/users/<int:user_id>/unlock", methods=["POST"])
    @admin_required
    def admin_unlock_user(user_id: int):
        db = get_db()
        target = db.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)
        db.execute("UPDATE users SET locked_until = NULL, failed_streak = 0 WHERE id = ?", (user_id,))
        db.execute("DELETE FROM rate_limits WHERE rate_key LIKE ?", (f"%:{target['username'].lower()}",))
        db.commit()
        _audit("ADMIN_UNLOCK_USER", target["username"], "Administrator cleared account lockout and rate limits.")
        flash(f"Unlocked account '{target['username']}'.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/toggle-active", methods=["POST"])
    @admin_required
    def admin_toggle_active(user_id: int):
        if user_id == int(g.current_user["id"]):
            flash("You cannot deactivate your own admin account.", "warning")
            return redirect(url_for("admin_users"))
        db = get_db()
        target = db.execute("SELECT username, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)
        new_state = 0 if int(target["is_active"]) == 1 else 1
        db.execute("UPDATE users SET is_active = ?, session_version = session_version + 1 WHERE id = ?", (new_state, user_id))
        if new_state == 0:
            db.execute("UPDATE active_sessions SET revoked = 1 WHERE user_id = ?", (user_id,))
        db.commit()
        action = "ADMIN_ACTIVATE_USER" if new_state == 1 else "ADMIN_DEACTIVATE_USER"
        _audit(action, target["username"], f"Changed active state to {new_state}.")
        flash(f"Account '{target['username']}' is now {'active' if new_state else 'deactivated'}.", "info")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/toggle-role", methods=["POST"])
    @admin_required
    def admin_toggle_role(user_id: int):
        if user_id == int(g.current_user["id"]):
            flash("You cannot remove your own admin role.", "warning")
            return redirect(url_for("admin_users"))
        db = get_db()
        target = db.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)
        new_role = "user" if target["role"] == "admin" else "admin"
        db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        db.commit()
        _audit("ADMIN_ROLE_CHANGED", target["username"], f"Role changed from {target['role']} to {new_role}.")
        flash(f"Role for '{target['username']}' updated to {new_role.upper()}.", "info")
        return redirect(url_for("admin_users"))

    @app.route("/admin/audit-logs")
    @admin_required
    def admin_audit_logs():
        rows = get_db().execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200").fetchall()
        return render_template("admin_audit.html", logs=[dict(r) for r in rows])

    @app.route("/admin/health")
    @admin_required
    def admin_health():
        db = get_db()
        integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
        db_path = app.config["DATABASE_PATH"]
        db_size_kb = round(db_path.stat().st_size / 1024, 1) if db_path.exists() else 0.0
        table_counts = {
            t: int(db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
            for t in ("users", "login_history", "trusted_devices", "active_sessions", "audit_logs", "notifications", "recovery_codes")
        }

        # Real ML inference latency probe
        t0 = time.perf_counter()
        sample_pred = risk_engine.predict({
            "login_hour": 14, "is_unusual_hour": 0, "is_new_device": 0,
            "is_new_ip": 0, "is_new_location": 0, "failed_attempts_recent": 0,
            "ip_change_count_24h": 1, "time_since_last_login_hours": 8.0, "is_rapid_retry": 0,
        })
        ml_latency_ms = round((time.perf_counter() - t0) * 1000, 1)

        # OpenCV cascade check
        cascade_ok = False
        try:
            from pathlib import Path as _P
            cascade_ok = _P(cv2.data.haarcascades, "haarcascade_frontalface_default.xml").exists() and hasattr(cv2, "CascadeClassifier")
        except Exception:
            cascade_ok = False

        disk = shutil.disk_usage(str(db_path.parent))
        disk_free_gb = round(disk.free / (1024**3), 2)
        uptime_min = round((time.monotonic() - APP_START_TIME) / 60, 1)

        checks = [
            {"name": "SQLite Database Integrity", "status": "OK" if integrity == "ok" else "ERROR", "ok": integrity == "ok", "detail": f"PRAGMA integrity_check = {integrity} ({db_size_kb} KB)"},
            {"name": "Scikit-learn ML Risk Engine", "status": "OK" if sample_pred["is_ml_prediction"] else "WARN", "ok": sample_pred["is_ml_prediction"], "detail": f"{sample_pred['model_name']} · Inference latency: {ml_latency_ms} ms"},
            {"name": "OpenCV Haar Cascade Detector", "status": "OK" if cascade_ok else "ERROR", "ok": cascade_ok, "detail": f"OpenCV {cv2.__version__} · Built-in frontal face XML"},
            {"name": "CSRF & Security Headers", "status": "OK" if app.config["WTF_CSRF_ENABLED"] else "WARN", "ok": bool(app.config["WTF_CSRF_ENABLED"]), "detail": "Flask-WTF CSRFProtect, CSP, X-Frame-Options, nosniff"},
            {"name": "Disk Space", "status": "OK" if disk_free_gb > 1.0 else "WARN", "ok": disk_free_gb > 1.0, "detail": f"{disk_free_gb} GB free on workspace volume"},
        ]
        return render_template(
            "admin_health.html",
            checks=checks,
            table_counts=table_counts,
            python_version=platform.python_version(),
            flask_version=importlib.metadata.version("flask"),
            opencv_version=cv2.__version__,
            uptime_min=uptime_min,
            metrics=risk_engine.get_metrics(),
        )

    @app.route("/admin/export-history")
    @admin_required
    def admin_export_history():
        rows = get_db().execute(
            """
            SELECT created_at, username, full_name, email, ip_address, approx_location,
                   device_info, auth_method, status, ml_risk_level, ml_risk_score, suspicious_details
            FROM login_history ORDER BY created_at DESC LIMIT 1000
            """
        ).fetchall()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "Timestamp (UTC)", "Username", "Full Name", "Email", "IP Address",
            "Approx Location (Demo)", "Device", "Auth Method", "Status",
            "ML Risk Level", "ML Risk Score", "Details",
        ])
        for r in rows:
            writer.writerow([safe_csv_cell(r[col]) for col in r.keys()])
        _audit("REPORT_EXPORTED_CSV", "login_history", f"Exported {len(rows)} login rows to CSV.")
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=sentinel_mfa_security_history.csv"},
        )

    @app.route("/admin/export-report")
    @admin_required
    def admin_export_report():
        db = get_db()
        report = {
            "generated_at": utc_iso(),
            "generated_by": g.current_user["username"],
            "application": f"{app.config['APP_NAME']} v{app.config['APP_VERSION']}",
            "summary": {
                "total_users": int(db.execute("SELECT COUNT(*) FROM users").fetchone()[0]),
                "active_sessions": int(db.execute("SELECT COUNT(*) FROM active_sessions WHERE revoked = 0").fetchone()[0]),
                "total_login_events": int(db.execute("SELECT COUNT(*) FROM login_history").fetchone()[0]),
                "suspicious_events": int(db.execute("SELECT COUNT(*) FROM login_history WHERE is_suspicious = 1").fetchone()[0]),
                "high_risk_events": int(db.execute("SELECT COUNT(*) FROM login_history WHERE risk_level = 'High Risk'").fetchone()[0]),
            },
            "ml_model_metrics": risk_engine.get_metrics(),
            "recent_high_risk_events": [
                dict(r) for r in db.execute(
                    "SELECT created_at, username, ip_address, approx_location, device_info, status, risk_level, risk_score, suspicious_details FROM login_history WHERE risk_level = 'High Risk' ORDER BY created_at DESC LIMIT 25"
                ).fetchall()
            ],
            "recent_audit_logs": [
                dict(r) for r in db.execute(
                    "SELECT created_at, actor_username, action, target, details FROM audit_logs ORDER BY created_at DESC LIMIT 50"
                ).fetchall()
            ],
        }
        _audit("REPORT_EXPORTED_JSON", "security_report", "Exported comprehensive JSON security report.")
        return Response(
            json.dumps(report, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=sentinel_mfa_security_report.json"},
        )

    @app.route("/api/admin/analyze-risk", methods=["POST"])
    @admin_required
    def api_admin_analyze_risk():
        data = request.get_json(silent=True) or {}
        try:
            features = {
                "login_hour": max(0, min(23, int(data.get("login_hour", 14)))),
                "is_unusual_hour": 1 if int(data.get("is_unusual_hour", 0)) else 0,
                "is_new_device": 1 if int(data.get("is_new_device", 0)) else 0,
                "is_new_ip": 1 if int(data.get("is_new_ip", 0)) else 0,
                "is_new_location": 1 if int(data.get("is_new_location", 0)) else 0,
                "failed_attempts_recent": max(0, min(8, int(data.get("failed_attempts_recent", 0)))),
                "ip_change_count_24h": max(0, min(6, int(data.get("ip_change_count_24h", 1)))),
                "time_since_last_login_hours": max(0.1, min(720.0, float(data.get("time_since_last_login_hours", 12.0)))),
                "is_rapid_retry": 1 if int(data.get("is_rapid_retry", 0)) else 0,
            }
        except (TypeError, ValueError):
            return jsonify({"ok": False, "message": "Invalid numeric input."}), 400
        return jsonify({"ok": True, **risk_engine.predict(features)})

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------
    @app.errorhandler(CSRFError)
    def handle_csrf_error(_exc: CSRFError):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "message": "Security token expired. Refresh and retry."}), 400
        flash("Your form security token expired. Please try again.", "warning")
        return redirect(request.referrer or url_for("login"))

    @app.errorhandler(403)
    def handle_403(_exc):
        return render_template("error.html", code=403, title="Access Denied", message="You do not have permission to view this page."), 403

    @app.errorhandler(404)
    def handle_404(_exc):
        return render_template("error.html", code=404, title="Page Not Found", message="The page you requested does not exist."), 404

    @app.errorhandler(429)
    def handle_429(_exc):
        return render_template("error.html", code=429, title="Too Many Requests", message="Please wait a moment before trying again."), 429

    @app.errorhandler(500)
    def handle_500(_exc):
        return render_template("error.html", code=500, title="Internal Server Error", message="Something went wrong while processing your request."), 500

    return app


app = create_app()

if __name__ == "__main__":
    import threading

    def _warmup_ml_model() -> None:
        try:
            app.extensions["risk_engine"]._ensure_loaded()
        except Exception:
            pass

    threading.Thread(target=_warmup_ml_model, daemon=True).start()
    print("=" * 68)
    print("  SentinelMFA v2 - AI-Powered Identity & Threat Defense Platform")
    print("  Open in your browser: http://127.0.0.1:5000")
    print("=" * 68)
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
