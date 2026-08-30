"""Simulated IoT client that interacts with the server-side functions.

The client demonstrates registration, login, session validation,
sensor-data generation/submission, and logout without using networking.
"""
import random
import time
from typing import Optional

from . import server
from . import database as db
from . import auth as auth_module


class SimulatedDevice:
    def __init__(self, device_id: str, username: str):
        self.device_id = device_id
        self.username = username
        self._token: Optional[str] = None

    def generate_sensor_reading(self):
        """Generate a realistic sensor reading.

        temperature: 15-40 C
        humidity: 20-90 %
        """
        temperature = round(random.uniform(15.0, 40.0), 2)
        humidity = round(random.uniform(20.0, 90.0), 2)
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        return {"temperature": temperature, "humidity": humidity, "timestamp": timestamp}

    def register(self, password: str):
        server.register_device(self.device_id, self.username, password)

    def login(self, password: str):
        token = server.login_device(self.device_id, password)
        self._token = token
        return token

    def validate_session(self):
        if not self._token:
            raise PermissionError("No session token")
        return server.validate_session(self._token)

    def submit_reading(self, reading: dict):
        if not self._token:
            raise PermissionError("Not authenticated")
        return server.submit_sensor_data(self._token, reading["temperature"], reading["humidity"], reading.get("timestamp"))

    def logout(self):
        if not self._token:
            return False
        ok = server.logout_device(self._token)
        if ok:
            self._token = None
        return ok


def _mask_token(token: str) -> str:
    if not token:
        return ""
    return token[:6] + "..." + token[-6:]


def demo():
    print("=== IoT Security Application Demo ===")
    # Ensure the application database exists and tables are created.
    # This uses the centralized initialization in app.database and is
    # safe to run repeatedly.
    try:
        db.initialize_database()
    except Exception:
        # If initialization fails, print a non-sensitive error and exit demo.
        print("Failed to initialize application database.")
        return
    device = SimulatedDevice("device-demo-1", "demo_user")

    print("\nDevice registration")
    try:
        device.register("demo_password_123")
        print("Registration successful for", device.device_id)
    except auth_module.RegistrationError:
        print("Device already registered; using existing device.")

    print("\nAuthentication")
    try:
        token = device.login("demo_password_123")
        print("Login successful. Session token:", _mask_token(token))
    except Exception:
        print("Authentication failed — access denied")
        return

    print("\nSession validation")
    dev = device.validate_session()
    print("Session valid for device:", dev.get("device_id"))

    print("\nGenerate sensor data")
    reading = device.generate_sensor_reading()
    print("Reading:", reading)

    print("\nSubmit sensor data")
    row = device.submit_reading(reading)
    print("Stored sensor data id:", row.get("id"))

    print("\nLogout")
    device.logout()
    print("Session invalidated")

    print("\n--- Failed login demo ---")
    device2 = SimulatedDevice("device-demo-2", "demo_user2")
    try:
        device2.login("wrong_password")
    except Exception:
        print("Authentication failed — access denied")


if __name__ == "__main__":
    demo()
