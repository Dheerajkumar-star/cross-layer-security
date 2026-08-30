import io
import sys
import tempfile
import unittest
from pathlib import Path

from app import client, database as db


class DemoRepeatableTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "demo_db.db"
        db.DB_PATH = self.db_path
        db.DB_DIR = self.db_path.parent

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_first_and_second_run(self):
        # Capture stdout
        buf = io.StringIO()
        old = sys.stdout
        try:
            sys.stdout = buf
            client.demo()
            out1 = buf.getvalue()
            buf.truncate(0)
            buf.seek(0)
            client.demo()
            out2 = buf.getvalue()
        finally:
            sys.stdout = old

        self.assertIn("Registration successful", out1)
        self.assertIn("Login successful", out1)
        self.assertIn("Session valid for device", out1)
        self.assertIn("Stored sensor data id", out1)

        # Second run should detect existing device
        self.assertIn("Device already registered; using existing device.", out2)
        self.assertIn("Login successful", out2)
        self.assertIn("Stored sensor data id", out2)


if __name__ == "__main__":
    unittest.main()
