import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from security import safe_filename, safe_file_id, valid_service_url, valid_proxy_url, valid_range_response, secure_captcha_url, safe_api_diagnostic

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

    def test_captcha_upgrade(self):
        self.assertEqual(secure_captcha_url("http://k2s.cc/api/v2/captcha.html?id=test"),
                         "https://k2s.cc/api/v2/captcha.html?id=test")
        self.assertEqual(secure_captcha_url("https://k2s.cc/api/v2/captcha.html?id=test"),
                         "https://k2s.cc/api/v2/captcha.html?id=test")
        for url in ("http://evil.test/api/v2/captcha.html?id=test",
                    "http://k2s.cc.evil.test/api/v2/captcha.html",
                    "http://k2s.cc/other", "http://user@k2s.cc/api/v2/captcha.html",
                    "http://k2s.cc:80/api/v2/captcha.html", None):
            with self.subTest(url=url), self.assertRaises(ValueError):
                secure_captcha_url(url)

    def test_redacted_diagnostics(self):
        self.assertEqual(safe_api_diagnostic(429, {}), "HTTP 429")
        self.assertEqual(safe_api_diagnostic(200, []), "Invalid JSON response structure")
        self.assertEqual(safe_api_diagnostic(200, {"url": "http://k2s.cc/private?key=secret"}),
                         "Download URL rejected: insecure HTTP")
        self.assertEqual(safe_api_diagnostic(200, {"status": "error", "message": "key expired secret"}),
                         "API rejected download key")
        self.assertEqual(safe_api_diagnostic(200, {"status": "error", "message": "private token secret"}),
                         "API error (details redacted)")
