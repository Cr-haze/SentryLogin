"""
otp_utils.py
-------------
Handles both supported MFA factors:

  1. TOTP (Time-based One-Time Password) — for authenticator apps like
     Google Authenticator / Authy, via the `pyotp` library. The code is
     never stored; it's verified live against the user's secret.

  2. Email OTP — a random 6-digit code emailed to the user via SMTP
     (`smtplib`), stored server-side with a short expiry window.

Email sending gracefully falls back to printing the OTP to the console
if no SMTP credentials are configured in the environment — this keeps
the project runnable out-of-the-box for local testing/demo purposes.
"""

import os
import random
import smtplib
from datetime import datetime, timedelta
from email.mime.text import MIMEText

import pyotp
import qrcode
import io
import base64

import db

EMAIL_OTP_TTL_SECONDS = int(os.environ.get("EMAIL_OTP_TTL_SECONDS", "300"))  # 5 minutes
ISSUER_NAME = os.environ.get("MFA_ISSUER_NAME", "SecureLoginMFA")


# --------------------------------------------------------------- TOTP ----
def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER_NAME)


def get_totp_qr_base64(secret: str, username: str) -> str:
    """Return a base64-encoded PNG QR code the user can scan in an authenticator app."""
    uri = get_totp_uri(secret, username)
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("utf-8")


def verify_totp_code(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)  # allow 1 step (~30s) of clock drift


# ---------------------------------------------------------- Email OTP ----
def generate_email_otp(username: str) -> str:
    code = f"{random.randint(0, 999999):06d}"
    expires_at = (datetime.now() + timedelta(seconds=EMAIL_OTP_TTL_SECONDS)).isoformat(timespec="seconds")
    db.set_pending_otp(username, code, "email_login", expires_at)
    return code


def verify_email_otp(username: str, code: str) -> bool:
    row = db.get_pending_otp(username)
    if row is None:
        return False
    if datetime.now() > datetime.fromisoformat(row["expires_at"]):
        db.clear_pending_otp(username)
        return False
    if row["otp_code"] != code:
        return False
    db.clear_pending_otp(username)
    return True


def send_email_otp(to_email: str, code: str) -> bool:
    """
    Send the OTP via SMTP. Requires these environment variables:
      SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM

    If they aren't set, falls back to printing the OTP to the console
    so the app remains fully testable without a real mail server.
    """
    host = os.environ.get("SMTP_HOST")
    port = os.environ.get("SMTP_PORT")
    user = os.environ.get("SMTP_USER")
    password = os.environ.get("SMTP_PASS")
    sender = os.environ.get("SMTP_FROM", user)

    if not all([host, port, user, password]):
        print(f"[DEV MODE — no SMTP configured] OTP for {to_email}: {code}")
        return True

    msg = MIMEText(f"Your login verification code is: {code}\nThis code expires in "
                    f"{EMAIL_OTP_TTL_SECONDS // 60} minutes.")
    msg["Subject"] = "Your Login Verification Code"
    msg["From"] = sender
    msg["To"] = to_email

    try:
        with smtplib.SMTP(host, int(port)) as server:
            server.starttls()
            server.login(user, password)
            server.sendmail(sender, [to_email], msg.as_string())
        return True
    except Exception as exc:
        print(f"[Email send failed, falling back to console] OTP for {to_email}: {code} ({exc})")
        return True
