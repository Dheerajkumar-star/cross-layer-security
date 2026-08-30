"""Application/server-side orchestration for the simulated IoT demo.

This module exposes functions that represent server-side endpoints that
operate on devices, sessions, and sensor data using the existing
`app.auth` and `app.database` modules. Networking is intentionally not
implemented; clients call these functions directly to simulate requests.
"""
from typing import Dict, Any, Optional

from . import auth, database as db


def register_device(device_id: str, username: str, password: str) -> Dict[str, Any]:
    """Register a device via the authentication layer.

    Returns the created device record (without revealing password hash).
    """
    device = auth.register_device(device_id, username, password)
    # Remove password_hash from returned dict for safety
    device.pop("password_hash", None)
    return device


def login_device(identifier: str, password: str) -> str:
    """Authenticate and create a session; returns session token."""
    token = auth.login(identifier, password)
    return token


def validate_session(token: str) -> Dict[str, Any]:
    """Validate session token and return associated device dict."""
    return auth.validate_session(token)


def submit_sensor_data(token: str, temperature: float, humidity: float, timestamp: Optional[str] = None) -> Dict[str, Any]:
    """Accept sensor data only if session token is valid.

    Returns the stored sensor_data row.
    """
    try:
        device = auth.validate_session(token)
    except auth.SessionError:
        raise PermissionError("Invalid or expired session")

    try:
        row = db.save_sensor_data(device.get("device_id"), temperature, humidity, timestamp)
        return row
    except db.IntegrityError:
        raise
    except db.DatabaseError:
        raise


def logout_device(token: str) -> bool:
    """Invalidate a session token."""
    return auth.logout(token)


if __name__ == "__main__":
    print("Server module for simulated IoT demo. Import and call functions directly.")
