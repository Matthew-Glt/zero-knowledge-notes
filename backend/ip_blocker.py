"""IP blocking middleware for the Notes app.

Tracks failed auth attempts and unauthorized route probes.
Supports temporary bans (in-memory counter) and permanent bans (SQLite).
"""

import time
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import request, jsonify, g

from config import Config
from models import get_db


class InMemoryCounter:
    """Thread-safe-ish in-memory fail counter for IPs.

    For multi-worker gunicorn, each worker has its own counter.
    The SQLite persisted bans provide the real security net.
    """

    def __init__(self):
        self._data: dict[str, list[float]] = {}

    def record(self, ip: str):
        """Record an event for this IP with current timestamp."""
        now = time.time()
        if ip not in self._data:
            self._data[ip] = []
        self._data[ip].append(now)
        # Prune events older than 1 hour
        cutoff = now - 3600
        self._data[ip] = [t for t in self._data[ip] if t > cutoff]

    def count_last_hour(self, ip: str) -> int:
        """Count events for this IP in the last hour."""
        now = time.time()
        cutoff = now - 3600
        events = self._data.get(ip, [])
        return sum(1 for t in events if t > cutoff)

    def clear(self, ip: str):
        """Clear events for an IP."""
        self._data.pop(ip, None)


# Shared in-memory counter (per-worker)
fail_counter = InMemoryCounter()
probe_counter = InMemoryCounter()


def is_ip_banned(ip: str) -> tuple[bool, str | None]:
    """Check if an IP is banned. Returns (is_banned, reason)."""
    try:
        db = get_db()
        cur = db.execute(
            'SELECT reason, expires_at FROM banned_ips WHERE ip = ?',
            (ip,)
        )
        row = cur.fetchone()
    except Exception:
        return False, None

    if row is None:
        return False, None

    reason, expires_at = row['reason'], row['expires_at']
    if expires_at is None:
        return True, reason  # permanent ban

    try:
        expires = datetime.fromisoformat(expires_at)
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) < expires:
            return True, reason  # temporary ban still active
    except ValueError:
        pass

    return False, None


def ban_ip(ip: str, reason: str, expires_at: str | None = None):
    """Add an IP to the ban list."""
    try:
        db = get_db()
        db.execute(
            'INSERT OR REPLACE INTO banned_ips (ip, reason, banned_at, expires_at) '
            'VALUES (?, ?, ?, ?)',
            (ip, reason, datetime.now(timezone.utc).isoformat(), expires_at)
        )
        db.commit()
    except Exception:
        pass


def get_client_ip():
    """Get the real client IP, respecting X-Forwarded-For."""
    forwarded = request.headers.get('X-Forwarded-For', '')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr or 'unknown'


def ip_block_middleware():
    """Run before each request to check if the IP is banned.

    Returns a 403 if banned. This is called from the Flask before_request handler.
    """
    ip = get_client_ip()

    # Skip ban check for static files
    path = request.path
    if not path.startswith('/api/'):
        return None

    banned, reason = is_ip_banned(ip)
    if banned:
        return jsonify({'error': 'access denied'}), 403

    return None


def record_failed_auth(ip: str):
    """Record a failed authentication attempt and ban if threshold exceeded."""
    fail_counter.record(ip)
    count = fail_counter.count_last_hour(ip)

    now = datetime.now(timezone.utc)

    if count >= Config.FAIL_THRESHOLD_LONG:
        expires = (now + timedelta(hours=Config.BAN_LONG_HOURS)).isoformat()
        ban_ip(ip, f'Too many failed auth attempts ({count})', expires)
    elif count >= Config.FAIL_THRESHOLD_TEMP:
        expires = (now + timedelta(minutes=Config.BAN_TEMP_MINUTES)).isoformat()
        ban_ip(ip, f'Failed auth attempts ({count})', expires)


def record_unauthorized_probe(ip: str):
    """Record an unauthorized route probe and ban if threshold exceeded."""
    probe_counter.record(ip)
    count = probe_counter.count_last_hour(ip)

    # Also check total events for permanent ban
    total = fail_counter.count_last_hour(ip) + probe_counter.count_last_hour(ip)
    now = datetime.now(timezone.utc)

    if total >= Config.TOTAL_EVENTS_PERMANENT:
        ban_ip(ip, 'Too many events — permanently banned', None)
        return

    if count >= Config.PROBE_THRESHOLD_LONG:
        expires = (now + timedelta(hours=Config.BAN_LONG_HOURS)).isoformat()
        ban_ip(ip, f'Too many unauthorized probes ({count})', expires)
    elif count >= Config.PROBE_THRESHOLD_TEMP:
        expires = (now + timedelta(minutes=Config.BAN_TEMP_MINUTES)).isoformat()
        ban_ip(ip, f'Unauthorized probes ({count})', expires)
