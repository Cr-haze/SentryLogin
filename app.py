"""
app.py
-------
Login System with Multi-Factor Authentication (MFA).

Flow:
    Register -> choose MFA method (TOTP or Email OTP) -> set up factor
    Login -> username + password verified -> OTP challenge -> access granted

Run with:
    python app.py
"""

import os
import re
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, session, flash

import db
import auth_utils
import otp_utils

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24).hex())

LOCK_AFTER_ATTEMPTS = 5
LOCKOUT_MINUTES = 5

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@app.before_request
def setup():
    db.init_db()


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# ------------------------------------------------------------ register --
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        mfa_method = request.form.get("mfa_method", "totp")

        if not USERNAME_RE.match(username):
            flash("Username must be 3-20 characters (letters, numbers, underscore).", "error")
            return render_template("register.html")
        if not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html")
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return render_template("register.html")
        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("register.html")
        if db.username_or_email_exists(username, email):
            flash("Username or email already registered.", "error")
            return render_template("register.html")
        if mfa_method not in ("totp", "email"):
            mfa_method = "totp"

        password_hash = auth_utils.hash_password(password)
        totp_secret = otp_utils.generate_totp_secret() if mfa_method == "totp" else None

        db.create_user(username, email, password_hash, mfa_method, totp_secret)

        if mfa_method == "totp":
            # Show QR code once so the user can enroll in their authenticator app
            qr_b64 = otp_utils.get_totp_qr_base64(totp_secret, username)
            return render_template(
                "register.html",
                totp_setup=True,
                totp_secret=totp_secret,
                qr_b64=qr_b64,
                username=username,
            )

        flash("Registration successful! You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


# --------------------------------------------------------------- login --
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        locked, until = db.is_locked_out(username)
        if locked:
            flash(f"Too many failed attempts. Try again after {until.strftime('%H:%M:%S')}.", "error")
            return render_template("login.html")

        user = db.get_user_by_username(username)
        if user is None or not auth_utils.verify_password(password, user["password_hash"]):
            db.record_failed_attempt(username, LOCK_AFTER_ATTEMPTS, LOCKOUT_MINUTES)
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        db.reset_attempts(username)

        # Password correct -> now challenge with second factor
        session["pending_user"] = username

        if user["mfa_method"] == "email":
            code = otp_utils.generate_email_otp(username)
            otp_utils.send_email_otp(user["email"], code)
            flash("A verification code has been sent to your email.", "success")
        else:
            flash("Enter the 6-digit code from your authenticator app.", "success")

        return redirect(url_for("verify_otp"))

    return render_template("login.html")


# ---------------------------------------------------------- verify otp --
@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    username = session.get("pending_user")
    if not username:
        return redirect(url_for("login"))

    user = db.get_user_by_username(username)
    if user is None:
        session.pop("pending_user", None)
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("otp_code", "").strip()

        if user["mfa_method"] == "totp":
            valid = otp_utils.verify_totp_code(user["totp_secret"], code)
        else:
            valid = otp_utils.verify_email_otp(username, code)

        if not valid:
            flash("Invalid or expired code. Please try again.", "error")
            return render_template("verify_otp.html", mfa_method=user["mfa_method"])

        session.pop("pending_user", None)
        session["user"] = username
        session["login_time"] = datetime.now().isoformat(timespec="seconds")
        flash("Login successful!", "success")
        return redirect(url_for("dashboard"))

    return render_template("verify_otp.html", mfa_method=user["mfa_method"])


@app.route("/resend-otp")
def resend_otp():
    username = session.get("pending_user")
    if not username:
        return redirect(url_for("login"))
    user = db.get_user_by_username(username)
    if user and user["mfa_method"] == "email":
        code = otp_utils.generate_email_otp(username)
        otp_utils.send_email_otp(user["email"], code)
        flash("A new verification code has been sent.", "success")
    return redirect(url_for("verify_otp"))


# ----------------------------------------------------------- dashboard --
@app.route("/dashboard")
@login_required
def dashboard():
    user = db.get_user_by_username(session["user"])
    return render_template("dashboard.html", user=user, login_time=session.get("login_time"))


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been securely logged out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    db.init_db()
    app.run(debug=True)
