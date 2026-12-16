"""Pengujian antarmuka website (Flask test client). Dilewati jika Flask tidak terpasang."""

import io
import json
import os
import tempfile
import unittest

try:
    import flask  # noqa: F401
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "Flask tidak terpasang")
class TestWebApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["SECURESHARE_WEB_DATA"] = cls.tmp.name
        from webapp import app as webapp_module

        cls.mod = webapp_module
        cls.mod.DATA = __import__("pathlib").Path(cls.tmp.name)
        cls.c = webapp_module.app.test_client()
        for name in ("alice", "bob", "mallory"):
            r = cls.c.post("/api/users", json={"name": name})
            assert r.get_json()["ok"], r.get_json()

    @classmethod
    def tearDownClass(cls):
        os.environ.pop("SECURESHARE_WEB_DATA", None)
        cls.tmp.cleanup()

    def send(self, data=b"Dokumen rahasia web", sender="alice", rcpt="bob"):
        r = self.c.post("/api/send", data={"sender": sender, "recipient": rcpt,
                                           "file": (io.BytesIO(data), "dok.txt")},
                        content_type="multipart/form-data")
        return r.get_json()

    def receive(self, pkg, rcpt="bob", sender="alice", **extra):
        return self.c.post("/api/receive", data={"recipient": rcpt, "sender": sender,
                                                 "package_text": json.dumps(pkg), **extra}).get_json()

    def test_index_and_users(self):
        self.assertEqual(self.c.get("/").status_code, 200)
        names = [u["name"] for u in self.c.get("/api/users").get_json()]
        self.assertEqual(names, ["alice", "bob", "mallory"])

    def test_invalid_username_rejected(self):
        self.assertFalse(self.c.post("/api/users", json={"name": "../etc"}).get_json()["ok"])
        self.assertFalse(self.c.post("/api/users", json={"name": "alice"}).get_json()["ok"])

    def test_send_receive_roundtrip(self):
        s = self.send()
        self.assertTrue(s["ok"])
        self.assertEqual(len(s["steps"]), 5)
        r = self.receive(s["package"])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["preview"], "Dokumen rahasia web")
        self.assertTrue(all(st["ok"] for st in r["steps"]))

    def test_tampered_package_rejected_with_steps(self):
        pkg = self.send()["package"]
        pkg["header"]["filename"] = "virus.exe"
        r = self.receive(pkg)
        self.assertFalse(r["ok"])
        self.assertFalse(r["steps"][-1]["ok"])
        self.assertIn("ECDSA", r["steps"][-1]["step"])

    def test_wrong_receiver(self):
        r = self.receive(self.send()["package"], rcpt="mallory")
        self.assertFalse(r["ok"])

    def test_all_attacks_defended(self):
        for name in self.mod.ATTACKS:
            r = self.c.post(f"/api/attack/{name}").get_json()
            self.assertTrue(r["ok"] and r["defended"], name)

    def test_toy_calculator_matches_slides(self):
        r = self.c.post("/api/toy", json={"op": "add", "P": [2, 4], "Q": [5, 9]}).get_json()
        self.assertEqual(r["result"], [8, 8])
        r = self.c.post("/api/toy", json={"op": "double", "P": [2, 4]}).get_json()
        self.assertEqual(r["result"], [5, 9])
        r = self.c.post("/api/toy", json={"op": "mul", "P": [2, 7], "k": 13}).get_json()
        self.assertIsNone(r["result"])


if __name__ == "__main__":
    unittest.main()
