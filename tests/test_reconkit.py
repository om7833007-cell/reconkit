"""Offline tests: everything runs against a throwaway server on 127.0.0.1."""

import json
import os
import socket
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import reconkit

PAGE = b"<html><head><title>reconkit  test page</title></head><body>contact: ops@example.test</body></html>"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib naming
        routes = {
            "/": (200, {"Content-Type": "text/html; charset=utf-8", "X-Frame-Options": "DENY"}, PAGE),
            "/admin": (200, {"Content-Type": "text/html"}, b"admin area"),
            "/robots.txt": (200, {"Content-Type": "text/plain"}, b"User-agent: *"),
            "/redirect": (302, {"Location": "/"}, b""),
        }
        status, headers, body = routes.get(self.path, (404, {"Content-Type": "text/plain"}, b"nope"))
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()


class ScopeTests(unittest.TestCase):
    def test_allows_exact_subdomain_and_rejects_others(self):
        scope = reconkit.Scope()
        scope.authorize("https://Example.com:8443/login")
        self.assertTrue(scope.allows("example.com"))
        self.assertTrue(scope.allows("api.example.com"))
        self.assertFalse(scope.allows("example.com.evil.test"))
        self.assertFalse(scope.allows("other.test"))

    def test_wildcard_and_ip_entries(self):
        scope = reconkit.Scope()
        scope.authorize("*.example.test, 10.0.0.5")
        self.assertTrue(scope.allows("www.example.test"))
        self.assertTrue(scope.allows("10.0.0.5"))
        self.assertFalse(scope.allows("10.0.0.6"))

    def test_gate_blocks_unscoped_target(self):
        session = reconkit.Session()
        with self.assertRaises(reconkit.ScopeError):
            reconkit.gate(session, "example.test")
        session.scope.authorize("example.test")
        reconkit.gate(session, "www.example.test")
        with self.assertRaises(reconkit.ScopeError):
            reconkit.gate(session, "elsewhere.test")


class HttpTests(ServerTestCase):
    def test_probe_reads_status_title_and_security_headers(self):
        info = reconkit.http_probe(self.base + "/", timeout=3)
        self.assertEqual(info["status"], 200)
        self.assertEqual(info["title"], "reconkit test page")
        self.assertIn("x-frame-options", info["present_headers"])
        self.assertIn("content-security-policy", info["missing_headers"])
        self.assertNotIn("body", info)

    def test_redirect_chain_is_recorded(self):
        info = reconkit.http_probe(self.base + "/redirect", timeout=3)
        self.assertEqual(info["status"], 200)
        self.assertEqual(len(info["chain"]), 2)
        self.assertTrue(info["chain"][0].endswith("/redirect"))

    def test_redirect_outside_allowed_targets_is_not_followed(self):
        info = reconkit.http_probe(self.base + "/redirect", timeout=3, allow_target=lambda target: False)
        self.assertEqual(info["status"], 302)
        self.assertEqual(len(info["chain"]), 1)

    def test_harvest_finds_emails_and_links(self):
        result = reconkit.harvest(self.base + "/", timeout=3)
        self.assertEqual(result["emails"], ["ops@example.test"])

    def test_probe_paths_reports_only_existing(self):
        found = {entry["path"]: entry["status"] for entry in
                 reconkit.probe_paths(self.base, ["admin", "does-not-exist", "robots.txt"], timeout=3, threads=3)}
        self.assertEqual(found.get("/admin"), 200)
        self.assertEqual(found.get("/robots.txt"), 200)
        self.assertNotIn("/does-not-exist", found)


class PortScanTests(ServerTestCase):
    def test_finds_open_port_only(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        found = {entry["port"] for entry in
                 reconkit.scan_ports("127.0.0.1", [self.port, closed_port], timeout=0.5, threads=2)}
        self.assertIn(self.port, found)
        self.assertNotIn(closed_port, found)


class ReportTests(unittest.TestCase):
    def test_report_writes_markdown_and_json(self):
        session = reconkit.Session()
        session.scope.authorize("example.test")
        session.add("dns", "example.test", {"A": ["192.0.2.10"]})
        session.add("ports", "example.test", [{"port": 443, "service": "https", "banner": ""}])
        with tempfile.TemporaryDirectory() as tmp:
            markdown_path, json_path = reconkit.write_report(session, str(Path(tmp) / "run"))
            text = markdown_path.read_text()
            self.assertIn("example.test", text)
            self.assertIn("| port |", text)
            payload = json.loads(json_path.read_text())
            self.assertEqual(payload["scope"], ["example.test"])
            self.assertEqual(len(payload["results"]), 2)


class DispatchTests(unittest.TestCase):
    def test_unknown_command_and_scope_refusal_do_not_raise(self):
        session = reconkit.Session()
        self.assertTrue(reconkit.dispatch(session, "nonsense"))
        self.assertTrue(reconkit.dispatch(session, "ports 127.0.0.1"))
        self.assertEqual(session.results, [])

    def test_failures_are_counted_for_exit_status(self):
        session = reconkit.Session()
        reconkit.dispatch(session, "ports 127.0.0.1")
        self.assertEqual(session.errors, 1)
        self.assertEqual(reconkit.main(["-c", "ports 127.0.0.1"]), 1)

    def test_blank_command_is_ignored(self):
        session = reconkit.Session()
        self.assertTrue(reconkit.dispatch(session, "   "))
        self.assertEqual(session.errors, 0)

    def test_bad_port_is_a_recon_error(self):
        with self.assertRaises(reconkit.ReconError):
            reconkit.http_request("http://127.0.0.1:notaport/", timeout=1)

    def test_quit_returns_false(self):
        self.assertFalse(reconkit.dispatch(reconkit.Session(), "quit"))


if __name__ == "__main__":
    unittest.main()


class BriefTests(unittest.TestCase):
    """The gateway call is faked; no test reaches the network."""

    def session_with_result(self):
        session = reconkit.Session()
        session.scope.authorize("example.com")
        session.add("dns", "example.com", {"A": ["192.0.2.1"]})
        return session

    def test_brief_sends_results_and_returns_answer(self):
        calls = {}

        class FakeCompletions:
            def create(self, **kwargs):
                calls.update(kwargs)
                message = types.SimpleNamespace(content=" Open port 443. ")
                usage = types.SimpleNamespace(prompt_tokens=10, completion_tokens=5, cost=0.000012)
                return types.SimpleNamespace(choices=[types.SimpleNamespace(message=message)], usage=usage)

        class FakeClient:
            chat = types.SimpleNamespace(completions=FakeCompletions())

        answer, usage = reconkit.ai_brief(self.session_with_result(), "what next?", client=FakeClient())
        self.assertEqual(answer, "Open port 443.")
        self.assertEqual(usage.cost, 0.000012)
        self.assertGreaterEqual(calls["max_tokens"], 1)
        self.assertIn("192.0.2.1", calls["messages"][1]["content"])

    def test_brief_without_results_is_a_recon_error(self):
        with self.assertRaises(reconkit.ReconError):
            reconkit.ai_brief(reconkit.Session(), "hello")

    @unittest.skipUnless(reconkit.HAVE_OPENAI, "openai package not installed")
    def test_client_points_at_routerplus_when_key_is_set(self):
        with mock.patch.dict(os.environ, {"ROUTERPLUS_API_KEY": "tm_vk_test"}):
            client = reconkit.ai_client()
        self.assertEqual(str(client.base_url).rstrip("/"), reconkit.ROUTERPLUS_BASE_URL)

    @unittest.skipUnless(reconkit.HAVE_OPENAI, "openai package not installed")
    def test_client_without_any_key_is_a_recon_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(reconkit.ReconError):
                reconkit.ai_client()
