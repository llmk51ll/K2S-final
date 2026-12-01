import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from security import safe_filename, safe_file_id, valid_service_url, valid_proxy_url, valid_range_response

class SecurityTests(unittest.TestCase):
    def test_names(self):
        self.assertEqual(safe_filename("archive.zip"), "archive.zip")
        for name in ("../x", "a/b", "a\\b", "C:evil", "NUL.txt", "COM1", "a.", "a ", ""):
            with self.subTest(name=name), self.assertRaises(ValueError):
                safe_filename(name)
        with self.assertRaises(ValueError):
            safe_file_id("../file")

    def test_hosts(self):
        self.assertTrue(valid_service_url("https://cmb-speed.k2s.cc/file"))
        for url in ("http://k2s.cc/x", "https://k2s.cc.evil.test/x", "https://evil.test/x",
                    "https://user@k2s.cc/x", "https://k2s.cc:444/x", "https://127.0.0.1/x"):
            self.assertFalse(valid_service_url(url), url)

    def test_proxies(self):
        self.assertTrue(valid_proxy_url("http://8.8.8.8:8080"))
        for url in ("http://127.0.0.1:8080", "http://10.0.0.1:80", "http://100.64.0.1:80",
                    "http://user@8.8.8.8:80", "http://8.8.8.8:99999"):
            self.assertFalse(valid_proxy_url(url), url)

    def test_ranges(self):
        headers = {"Content-Range": "bytes 10-19/100", "Content-Length": "10"}
        self.assertTrue(valid_range_response(SimpleNamespace(status_code=206, headers=headers), 10, 20, 100))
        self.assertFalse(valid_range_response(SimpleNamespace(status_code=200, headers=headers), 10, 20, 100))
        for bad in ({"Content-Range": "bytes 0-9/100"}, {"Content-Length": "11"}, {"Content-Encoding": "gzip"}):
            self.assertFalse(valid_range_response(SimpleNamespace(status_code=206, headers={**headers, **bad}), 10, 20, 100))
