import tempfile
from pathlib import Path
import unittest

from app import database as db, server


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "fresh_app.db"
        # point the module to a fresh test DB
        db.DB_PATH = self.db_path
        db.DB_DIR = self.db_path.parent

    def tearDown(self):
        self.tmp.cleanup()

    def test_initialize_then_register(self):
        # DB should not exist yet
        self.assertFalse(self.db_path.exists())
        # Initialize
        db.initialize_database()
        # DB file should now exist and tables created
        self.assertTrue(self.db_path.exists())
        # Try to register a device using server API which uses auth layer
        device = server.register_device("startup-dev", "startup-user", "startup-pass123")
        self.assertEqual(device.get("device_id"), "startup-dev")


if __name__ == "__main__":
    unittest.main()
