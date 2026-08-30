import unittest
import tempfile
from pathlib import Path

from app import client, server, database as db


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_client.db"
        db.DB_PATH = self.db_path
        db.DB_DIR = self.db_path.parent
        db.initialize_database()

    def tearDown(self):
        self.tmp.cleanup()

    def test_successful_registration_and_login(self):
        d = client.SimulatedDevice("devX", "userX")
        d.register("strongpassX")
        token = d.login("strongpassX")
        self.assertIsInstance(token, str)

    def test_session_validation(self):
        d = client.SimulatedDevice("devY", "userY")
        d.register("strongpassY")
        d.login("strongpassY")
        device = d.validate_session()
        self.assertEqual(device.get("device_id"), "devY")

    def test_sensor_generation_ranges(self):
        d = client.SimulatedDevice("devZ", "userZ")
        r = d.generate_sensor_reading()
        self.assertGreaterEqual(r["temperature"], 15.0)
        self.assertLessEqual(r["temperature"], 40.0)
        self.assertGreaterEqual(r["humidity"], 20.0)
        self.assertLessEqual(r["humidity"], 90.0)

    def test_authenticated_sensor_submission_and_storage(self):
        d = client.SimulatedDevice("devS", "userS")
        d.register("strongpassS")
        d.login("strongpassS")
        reading = d.generate_sensor_reading()
        row = d.submit_reading(reading)
        self.assertIn("id", row)
        # verify in DB
        conn = db.get_connection()
        try:
            cur = conn.execute("SELECT * FROM sensor_data WHERE id = ?", (row.get("id"),))
            r = cur.fetchone()
            self.assertIsNotNone(r)
        finally:
            conn.close()

    def test_unauthenticated_submission_rejected(self):
        d = client.SimulatedDevice("devU", "userU")
        d.register("strongpassU")
        reading = d.generate_sensor_reading()
        with self.assertRaises(PermissionError):
            d.submit_reading(reading)

    def test_invalid_session_rejected(self):
        d = client.SimulatedDevice("devV", "userV")
        d.register("strongpassV")
        d._token = "invalidtoken"
        reading = d.generate_sensor_reading()
        with self.assertRaises(PermissionError):
            d.submit_reading(reading)

    def test_logout_and_session_invalidation(self):
        d = client.SimulatedDevice("devL", "userL")
        d.register("strongpassL")
        d.login("strongpassL")
        ok = d.logout()
        self.assertTrue(ok)
        with self.assertRaises(Exception):
            d.validate_session()

    def test_security_event_recorded_on_submission(self):
        d = client.SimulatedDevice("devE", "userE")
        d.register("strongpassE")
        d.login("strongpassE")
        reading = d.generate_sensor_reading()
        d.submit_reading(reading)
        conn = db.get_connection()
        try:
            cur = conn.execute("SELECT event_type FROM security_events WHERE event_type = ?", ("session_created",))
            rows = cur.fetchall()
            self.assertTrue(len(rows) >= 1)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
