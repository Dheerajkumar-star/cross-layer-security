import unittest
import tempfile
from pathlib import Path
import time

from app import auth, database as db


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "test_auth.db"
        db.DB_PATH = self.db_path
        db.DB_DIR = self.db_path.parent
        db.initialize_database()

    def tearDown(self):
        self.tempdir.cleanup()

    def test_successful_registration(self):
        r = auth.register_device("devA", "userA", "strongpass1")
        self.assertEqual(r["device_id"], "devA")

    def test_duplicate_device_rejection(self):
        auth.register_device("devB", "userB", "strongpass1")
        with self.assertRaises(auth.RegistrationError):
            auth.register_device("devB", "userB2", "strongpass2")

    def test_duplicate_username_rejection(self):
        auth.register_device("devC", "userC", "strongpass1")
        with self.assertRaises(auth.RegistrationError):
            auth.register_device("devC2", "userC", "strongpass2")

    def test_password_not_stored_plaintext(self):
        auth.register_device("devD", "userD", "mypassword")
        rec = db.get_device(device_id="devD")
        self.assertNotEqual(rec.get("password_hash"), "mypassword")

    def test_password_hash_differs_from_plaintext(self):
        auth.register_device("devE", "userE", "anotherpass")
        rec = db.get_device(device_id="devE")
        self.assertTrue(rec.get("password_hash").startswith("scrypt$"))

    def test_successful_login_and_session_creation(self):
        auth.register_device("devF", "userF", "passlogin1")
        token = auth.login("devF", "passlogin1")
        self.assertIsInstance(token, str)
        sess = db.get_session(token)
        self.assertIsNotNone(sess)

    def test_wrong_password_rejection(self):
        auth.register_device("devG", "userG", "rightpass")
        with self.assertRaises(auth.LoginError):
            auth.login("devG", "wrongpass")

    def test_unknown_device_rejection(self):
        with self.assertRaises(auth.LoginError):
            auth.login("nope", "whatever")

    def test_valid_session_validation(self):
        auth.register_device("devH", "userH", "passv123")
        token = auth.login("devH", "passv123")
        device = auth.validate_session(token)
        self.assertEqual(device.get("device_id"), "devH")

    def test_invalid_session_rejection(self):
        with self.assertRaises(auth.SessionError):
            auth.validate_session("invalidtoken")

    def test_expired_session_rejection(self):
        auth.register_device("devI", "userI", "passi123")
        # create session with very short expiry
        token = auth.login("devI", "passi123", session_duration=1)
        time.sleep(2)
        with self.assertRaises(auth.SessionError):
            auth.validate_session(token)

    def test_logout(self):
        auth.register_device("devJ", "userJ", "passj123")
        token = auth.login("devJ", "passj123")
        ok = auth.logout(token)
        self.assertTrue(ok)
        with self.assertRaises(auth.SessionError):
            auth.validate_session(token)

    def test_security_event_for_success_and_failed_login(self):
        auth.register_device("devK", "userK", "passk123")
        with self.assertRaises(auth.LoginError):
            auth.login("devK", "badpass")
        # check that a failed login event exists
        conn = db.get_connection()
        try:
            cur = conn.execute("SELECT event_type FROM security_events WHERE event_type = ?", ("login_failed",))
            rows = cur.fetchall()
            self.assertTrue(len(rows) >= 1)
        finally:
            conn.close()
        # successful login event
        token = auth.login("devK", "passk123")
        conn = db.get_connection()
        try:
            cur = conn.execute("SELECT event_type FROM security_events WHERE event_type = ?", ("login_success",))
            rows = cur.fetchall()
            self.assertTrue(len(rows) >= 1)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
