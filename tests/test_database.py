import os
import tempfile
import unittest
from pathlib import Path

import app.database as db


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "test_app.db"
        # Point module to temporary DB
        db.DB_PATH = self.db_path
        db.DB_DIR = self.db_path.parent
        # Initialize fresh database
        db.initialize_database()

    def tearDown(self):
        self.tempdir.cleanup()

    def test_database_file_created(self):
        self.assertTrue(self.db_path.exists())

    def test_tables_exist(self):
        conn = db.get_connection()
        try:
            cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = {row[0] for row in cur.fetchall()}
            expected = {"devices", "sessions", "sensor_data", "security_events"}
            self.assertTrue(expected.issubset(tables))
        finally:
            conn.close()

    def test_device_creation_and_lookup(self):
        d = db.create_device("dev-1", "user1", "hash1")
        self.assertEqual(d["device_id"], "dev-1")
        by_id = db.get_device(device_id="dev-1")
        self.assertEqual(by_id["username"], "user1")
        by_user = db.get_device(username="user1")
        self.assertEqual(by_user["device_id"], "dev-1")

    def test_duplicate_device_rejection(self):
        db.create_device("dev-dup", "userdup", "h")
        with self.assertRaises(db.IntegrityError):
            db.create_device("dev-dup", "userdup2", "h2")
        with self.assertRaises(db.IntegrityError):
            db.create_device("dev-dup2", "userdup", "h3")

    def test_session_creation_and_lookup_and_invalidation(self):
        db.create_device("dev-ses", "user-ses", "h")
        sess = db.create_session("dev-ses", "token123", db._utc_now_iso())
        self.assertEqual(sess["token"], "token123")
        got = db.get_session("token123")
        self.assertEqual(got["device_id"], "dev-ses")
        self.assertTrue(int(got["active"]) == 1)
        res = db.invalidate_session("token123")
        self.assertTrue(res)
        got2 = db.get_session("token123")
        self.assertEqual(int(got2["active"]), 0)

    def test_sensor_data_insertion(self):
        db.create_device("dev-sensor", "user-sensor", "h")
        s = db.save_sensor_data("dev-sensor", 23.5, 55.1)
        self.assertEqual(s["device_id"], "dev-sensor")

    def test_security_event_insertion(self):
        e = db.save_security_event(None, "test_event", "description")
        self.assertEqual(e["event_type"], "test_event")

    def test_foreign_key_enforcement(self):
        # Creating session for non-existent device should raise IntegrityError
        with self.assertRaises(db.IntegrityError):
            db.create_session("no-such-device", "tkn", db._utc_now_iso())

    def test_parameterized_operations_safe(self):
        # Use a malicious-looking string and ensure it doesn't drop tables
        dangerous = "injection'); DROP TABLE devices; --"
        db.create_device(dangerous, "user-inj", "h")
        # Table should still exist and device retrievable
        row = db.get_device(device_id=dangerous)
        self.assertIsNotNone(row)


if __name__ == "__main__":
    unittest.main()
