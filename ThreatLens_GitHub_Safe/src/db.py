"""
src/db.py

A small, dependency-free auth layer (stdlib sqlite3 + werkzeug's password
hashing, which Flask already depends on — no flask-login required).

Provides:
  - init_db()               creates the users/scans tables if missing
  - create_user(u, p)       registers a new user (hashed password)
  - verify_user(u, p)       returns True/False
  - record_login(u)         bumps last_login + login_count for the Monitor page
  - log_scan(...)           records a scan for the Monitor page's history table
  - get_all_users()         for the Monitor page
  - get_recent_scans(n)     for the Monitor page
  - login_required(view)    decorator that redirects to /login if no session
  - admin_required(view)    same, but only lets the "admin" account through
"""

import sqlite3
from functools import wraps
from pathlib import Path
from datetime import datetime

from flask import session, redirect, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "app.db"


def _now() -> str:
    """SQLite's CURRENT_TIMESTAMP is always UTC, which showed up as
    timestamps looking hours 'in the past' for anyone not in that
    timezone. Using the machine's actual local clock instead."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT,
            last_login TEXT,
            login_count INTEGER DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            url TEXT NOT NULL,
            prediction TEXT NOT NULL,
            confidence REAL,
            model_used TEXT,
            scanned_at TEXT
        )
        """
    )
    conn.commit()

    # Projects built from an older zip might have a users table without
    # these two columns - add them if they're missing instead of crashing.
    existing_cols = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
    if "last_login" not in existing_cols:
        conn.execute("ALTER TABLE users ADD COLUMN last_login TEXT")
    if "login_count" not in existing_cols:
        conn.execute("ALTER TABLE users ADD COLUMN login_count INTEGER DEFAULT 0")
    conn.commit()

    # Create the admin account only when the owner supplies a password
    # through the environment. Never ship a public default password.
    import os
    admin_password = os.environ.get("THREATLENS_ADMIN_PASSWORD")
    admin_username = "admin"
    if admin_password:
        existing = conn.execute(
            "SELECT 1 FROM users WHERE username = ?", (admin_username,)
        ).fetchone()
        if not existing:
            conn.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (admin_username, generate_password_hash(admin_password), _now()),
            )
            conn.commit()
    conn.close()


def create_user(username: str, password: str) -> tuple[bool, str]:
    username = username.strip()
    if not username or not password:
        return False, "Username and password are required."
    if len(password) < 6:
        return False, "Password must be at least 6 characters."

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), _now()),
        )
        conn.commit()
        return True, "Account created."
    except sqlite3.IntegrityError:
        return False, "That username is already taken."
    finally:
        conn.close()


def verify_user(username: str, password: str) -> bool:
    conn = get_db()
    row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username.strip(),)).fetchone()
    conn.close()
    if not row:
        return False
    return check_password_hash(row["password_hash"], password)


def record_login(username: str):
    conn = get_db()
    conn.execute(
        "UPDATE users SET last_login = ?, login_count = COALESCE(login_count, 0) + 1 WHERE username = ?",
        (_now(), username.strip()),
    )
    conn.commit()
    conn.close()


def get_all_users() -> list:
    conn = get_db()
    rows = conn.execute(
        "SELECT username, created_at, last_login, login_count FROM users ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def log_scan(username: str, url: str, prediction: str, confidence: float, model_used: str):
    scanned_at = _now()
    conn = get_db()
    conn.execute(
        "INSERT INTO scans (username, url, prediction, confidence, model_used, scanned_at) VALUES (?, ?, ?, ?, ?, ?)",
        (username, url, prediction, confidence, model_used, scanned_at),
    )
    conn.commit()
    conn.close()


def get_recent_scans(limit: int = 200) -> list:
    conn = get_db()
    rows = conn.execute(
        "SELECT username, url, prediction, confidence, model_used, scanned_at FROM scans ORDER BY scanned_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("username"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("username"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        if session.get("username") != "admin":
            flash("That page is only visible to the admin account.", "error")
            return redirect(url_for("scanner"))
        return view(*args, **kwargs)
    return wrapped
