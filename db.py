"""
db.py
------
SQLite persistence layer for the Login System with MFA.

Tables:
    users(id, username, email, password_hash, mfa_method, totp_secret, created_at)
    pending_otp(username, otp_code, purpose, expires_at)
        Short-lived email OTP codes (TOTP codes are never stored — they're
        verified live against the secret using pyotp).
    login_attempts(username, attempts, locked_until)
        Basic rate limiting to slow down brute-force login attempts.
"""

import sqlite3
from datetime import datetime

DB_FILE = "login_mfa.db"


def get_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            mfa_method TEXT NOT NULL CHECK (mfa_method IN ('totp', 'email')),
            totp_secret TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS pending_otp (
            username TEXT PRIMARY KEY,
            otp_code TEXT NOT NULL,
            purpose TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT
        )
        """
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------- users --
def create_user(username, email, password_hash, mfa_method, totp_secret=None):
    conn = get_connection()
    conn.execute(
        "INSERT INTO users (username, email, password_hash, mfa_method, totp_secret, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (username, email, password_hash, mfa_method, totp_secret, datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()


def get_user_by_username(username):
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row


def username_or_email_exists(username, email):
    conn = get_connection()
    row = conn.execute(
        "SELECT 1 FROM users WHERE username = ? OR email = ?", (username, email)
    ).fetchone()
    conn.close()
    return row is not None


# ------------------------------------------------------------ pending otp --
def set_pending_otp(username, otp_code, purpose, expires_at_iso):
    conn = get_connection()
    conn.execute(
        "INSERT INTO pending_otp (username, otp_code, purpose, expires_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(username) DO UPDATE SET otp_code = excluded.otp_code, "
        "purpose = excluded.purpose, expires_at = excluded.expires_at",
        (username, otp_code, purpose, expires_at_iso),
    )
    conn.commit()
    conn.close()


def get_pending_otp(username):
    conn = get_connection()
    row = conn.execute("SELECT * FROM pending_otp WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row


def clear_pending_otp(username):
    conn = get_connection()
    conn.execute("DELETE FROM pending_otp WHERE username = ?", (username,))
    conn.commit()
    conn.close()


# -------------------------------------------------------- login attempts --
def record_failed_attempt(username, lock_after, lockout_minutes):
    from datetime import timedelta

    conn = get_connection()
    row = conn.execute(
        "SELECT attempts FROM login_attempts WHERE username = ?", (username,)
    ).fetchone()

    if row is None:
        conn.execute(
            "INSERT INTO login_attempts (username, attempts, locked_until) VALUES (?, 1, NULL)",
            (username,),
        )
        conn.commit()
        conn.close()
        return

    attempts = row["attempts"] + 1
    locked_until = None
    if attempts >= lock_after:
        locked_until = (datetime.now() + timedelta(minutes=lockout_minutes)).isoformat(timespec="seconds")

    conn.execute(
        "UPDATE login_attempts SET attempts = ?, locked_until = ? WHERE username = ?",
        (attempts, locked_until, username),
    )
    conn.commit()
    conn.close()


def is_locked_out(username):
    conn = get_connection()
    row = conn.execute(
        "SELECT locked_until FROM login_attempts WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    if row is None or row["locked_until"] is None:
        return False, None
    locked_until = datetime.fromisoformat(row["locked_until"])
    if datetime.now() < locked_until:
        return True, locked_until
    return False, None


def reset_attempts(username):
    conn = get_connection()
    conn.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
    conn.commit()
    conn.close()
