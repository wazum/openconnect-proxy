import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "auth" / "saml-auth.py"


def load_saml_auth():
    for name in ("yaml", "playwright", "playwright.sync_api"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["playwright.sync_api"].sync_playwright = None

    spec = importlib.util.spec_from_file_location("saml_auth", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


saml_auth = load_saml_auth()


class WriteResultTest(unittest.TestCase):
    def test_session_cookie_is_written_to_the_file_and_not_to_stdout(self):
        stdout = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            output_file = str(Path(directory) / "cookie.json")
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                saml_auth.write_result(
                    {"webvpn": "SECRET-SESSION"}, {}, "vpn.example.com", "anyconnect", output_file
                )
            written = json.loads(Path(output_file).read_text())

        self.assertEqual("webvpn=SECRET-SESSION", written["cookie"])
        self.assertEqual("", stdout.getvalue())


    def test_cookie_file_is_readable_by_its_owner_only(self):
        with tempfile.TemporaryDirectory() as directory:
            output_file = Path(directory) / "cookie.json"
            with contextlib.redirect_stderr(io.StringIO()):
                saml_auth.write_result(
                    {"webvpn": "SECRET-SESSION"}, {}, "vpn.example.com", "anyconnect", str(output_file)
                )
            mode = output_file.stat().st_mode & 0o777

        self.assertEqual(0o600, mode)


class GlobalProtectWriteResultTest(unittest.TestCase):
    def test_result_carries_what_openconnect_needs_for_a_saml_login(self):
        with tempfile.TemporaryDirectory() as directory:
            output_file = Path(directory) / "cookie.json"
            with contextlib.redirect_stderr(io.StringIO()):
                saml_auth.write_gp_result(
                    {"user": "alice@example.com", "cookie_name": "prelogin-cookie", "cookie": "SECRET"},
                    "gateway",
                    "vpn.example.com",
                    str(output_file),
                )
            written = json.loads(output_file.read_text())

        self.assertEqual("SECRET", written["cookie"])
        self.assertEqual("alice@example.com", written["user"])
        self.assertEqual("gateway:prelogin-cookie", written["usergroup"])
        self.assertEqual("gp", written["protocol"])


class GlobalProtectPreloginTest(unittest.TestCase):
    def test_redirect_saml_request_is_decoded_to_the_identity_provider_url(self):
        prelogin = (
            "<prelogin-response><status>Success</status>"
            "<saml-auth-method>REDIRECT</saml-auth-method>"
            "<saml-request>aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20vc3NvP2lkPTE=</saml-request>"
            "</prelogin-response>"
        )

        self.assertEqual(
            ("REDIRECT", "https://idp.example.com/sso?id=1"),
            saml_auth.gp_saml_request(prelogin),
        )


class GlobalProtectSamlResultTest(unittest.TestCase):
    def test_result_is_read_from_the_response_headers(self):
        headers = {
            "saml-auth-status": "1",
            "saml-username": "alice@example.com",
            "prelogin-cookie": "SECRET",
        }

        self.assertEqual(
            {"user": "alice@example.com", "cookie_name": "prelogin-cookie", "cookie": "SECRET"},
            saml_auth.gp_saml_result(headers, "<html></html>"),
        )


    def test_result_is_read_from_a_comment_when_the_headers_lack_it(self):
        body = (
            "<html><body>Login Successful!</body><!-- <saml-auth-status>1</saml-auth-status>"
            "<saml-username>alice@example.com</saml-username>"
            "<portal-userauthcookie>SECRET</portal-userauthcookie> --></html>"
        )

        self.assertEqual(
            {"user": "alice@example.com", "cookie_name": "portal-userauthcookie", "cookie": "SECRET"},
            saml_auth.gp_saml_result({}, body),
        )


class AuthTimeoutTest(unittest.TestCase):
    def test_empty_auth_timeout_falls_back_to_the_provider_timeout(self):
        with unittest.mock.patch.dict("os.environ", {"AUTH_TIMEOUT": ""}):
            self.assertEqual(45, saml_auth.auth_timeout({"timeout": 45}))


if __name__ == "__main__":
    unittest.main()
