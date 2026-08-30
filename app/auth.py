"""Authentication layer for device registration, login, and sessions.

This module implements secure password hashing using the standard
library `hashlib.scrypt` with a unique per-password salt and provides
registration, login, session validation, and logout helpers. It records
security events via `app.database.save_security_event` and keeps
database interactions inside `app.database`.
"""
from __future__ import annotations

import os
import base64
import hashlib
import secrets
import datetime
import re
from typing import Optional

from . import config
from . import database as db


class AuthError(Exception):
    pass


class RegistrationError(AuthError):
    pass


class LoginError(AuthError):
    pass


class SessionError(AuthError):
    pass


# Password hashing parameters for scrypt
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
SALT_LEN = 16


def _encode_hash(salt: bytes, key: bytes) -> str:
    # store as scrypt$<salt_b64>$<key_b64>$n$r$p
    return "scrypt${}${}${}${}${}".format(
        base64.b64encode(salt).decode(), base64.b64encode(key).decode(), SCRYPT_N, SCRYPT_R, SCRYPT_P
    )


def _decode_hash(stored: str):
    try:
        prefix, salt_b64, key_b64, n_s, r_s, p_s = stored.split("$")
        if prefix != "scrypt":
            raise ValueError("Unsupported hash prefix")
        salt = base64.b64decode(salt_b64)
        key = base64.b64decode(key_b64)
        n = int(n_s)
        r = int(r_s)
        p = int(p_s)
        return salt, key, n, r, p
    except Exception as e:
        raise ValueError("Invalid stored hash format") from e


def hash_password(password: str) -> str:
    """Hash `password` using scrypt with a random salt.

    Returns an encoded string that contains parameters, salt, and derived key.
    """
    if not isinstance(password, str):
        raise TypeError("password must be str")
    pwd = password.encode("utf-8")
    salt = os.urandom(SALT_LEN)
    key = hashlib.scrypt(pwd, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_DKLEN)
    return _encode_hash(salt, key)


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored hash string."""
    try:
        salt, key, n, r, p = _decode_hash(stored_hash)
    except ValueError:
        return False
    try:
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(key))
        return secrets.compare_digest(derived, key)
    except Exception:
        return False


# Validation helpers
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@+-]{3,64}$")


def _validate_device_id(device_id: str) -> None:
    if not device_id or not isinstance(device_id, str):
        raise RegistrationError("Invalid device_id")
    if not _DEVICE_ID_RE.match(device_id):
        raise RegistrationError("device_id format invalid")


def _validate_username(username: str) -> None:
    if not username or not isinstance(username, str):
        raise RegistrationError("Invalid username")
    if not _USERNAME_RE.match(username):
        raise RegistrationError("username format invalid")


def _validate_password(password: str) -> None:
    if not password or not isinstance(password, str):
        raise RegistrationError("Invalid password")
    if len(password) < 8:
        raise RegistrationError("Password must be at least 8 characters")


def register_device(device_id: str, username: str, password: str) -> dict:
    """Register a new device: validate input, hash password, store in DB.

    Returns the created device row dict. Raises RegistrationError on failure.
    """
    _validate_device_id(device_id)
    _validate_username(username)
    _validate_password(password)

    pwd_hash = hash_password(password)
    try:
        device = db.create_device(device_id, username, pwd_hash)
        # record event (do not include sensitive data)
        db.save_security_event(device_id, "device_registered", f"Device {device_id} registered")
        return device
    except db.IntegrityError as e:
        # Determine whether duplicate device or username
        raise RegistrationError("Device registration failed: duplicate device_id or username") from None
    except db.DatabaseError as e:
        raise RegistrationError("Device registration failed") from None


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def login(identifier: str, password: str, session_duration: Optional[int] = None) -> str:
    """Authenticate a device by device_id or username and return a session token.

    On success, a session is stored via the database layer and the token is returned.
    On failure, raises LoginError.
    """
    if not identifier or not password:
        raise LoginError("Authentication failed")

    # Determine whether identifier is device_id or username
    device = None
    try:
        if _DEVICE_ID_RE.match(identifier):
            device = db.get_device(device_id=identifier)
        if device is None:
            device = db.get_device(username=identifier)
    except db.DatabaseError:
        # Do not leak DB errors
        raise LoginError("Authentication failed")

    if device is None:
        # generic failure, record event without revealing existence
        db.save_security_event(None, "login_failed", "Login failed for identifier")
        raise LoginError("Authentication failed")

    stored = device.get("password_hash")
    if not verify_password(password, stored):
        db.save_security_event(device.get("device_id"), "login_failed", "Incorrect credentials")
        raise LoginError("Authentication failed")

    # Success: create session
    token = secrets.token_urlsafe(32)
    duration = session_duration if session_duration is not None else config.SESSION_DURATION_SECONDS
    expires_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=duration)).isoformat()
    try:
        sess = db.create_session(device.get("device_id"), token, expires_at)
        db.save_security_event(device.get("device_id"), "login_success", "Device logged in")
        db.save_security_event(device.get("device_id"), "session_created", f"Session created")
        return token
    except db.IntegrityError:
        # unlikely token collision; try again recursively a few times could be implemented
        raise LoginError("Authentication failed")
    except db.DatabaseError:
        raise LoginError("Authentication failed")


def validate_session(token: str) -> dict:
    """Validate session token and return associated device row dict.

    Raises SessionError if invalid or expired.
    """
    try:
        sess = db.get_session(token)
    except db.DatabaseError:
        raise SessionError("Session validation failed")
    if not sess:
        db.save_security_event(None, "session_invalid", "Session token invalid")
        raise SessionError("Invalid session")
    if int(sess.get("active", 0)) != 1:
        db.save_security_event(sess.get("device_id"), "session_invalid", "Session inactive")
        raise SessionError("Invalid session")
    expires_at = sess.get("expires_at")
    try:
        exp = datetime.datetime.fromisoformat(expires_at)
    except Exception:
        raise SessionError("Invalid session")
    if datetime.datetime.now(datetime.timezone.utc) >= exp:
        db.save_security_event(sess.get("device_id"), "session_invalid", "Session expired")
        raise SessionError("Session expired")

    # fetch device
    device = db.get_device(device_id=sess.get("device_id"))
    if not device:
        raise SessionError("Invalid session")
    return device


def logout(token: str) -> bool:
    """Invalidate a session token and record logout event."""
    try:
        sess = db.get_session(token)
        if not sess:
            return False
        device_id = sess.get("device_id")
        ok = db.invalidate_session(token)
        if ok:
            db.save_security_event(device_id, "logout", "Session logged out")
        return ok
    except db.DatabaseError:
        return False

