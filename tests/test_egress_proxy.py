import http.client
import http.server
import socket
import ssl
import threading
import unittest
from unittest.mock import patch

from agent_skill_check.evaluator import docker_sandbox, egress_proxy


class _EchoHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TestHostAllowlist(unittest.TestCase):
    def test_exact_domains_and_subdomains_only(self):
        allowlist = ("api.example.com", "example.org")
        self.assertTrue(egress_proxy.host_allowed("api.example.com", allowlist))
        self.assertTrue(egress_proxy.host_allowed("v1.api.example.com", allowlist))
        self.assertTrue(egress_proxy.host_allowed("EXAMPLE.ORG.", allowlist))
        self.assertFalse(egress_proxy.host_allowed("example.com", allowlist))
        self.assertFalse(egress_proxy.host_allowed("evil-example.org", allowlist))
        self.assertFalse(egress_proxy.host_allowed("example.org.evil", allowlist))
        self.assertFalse(egress_proxy.host_allowed("", allowlist))


class TestTargetValidation(unittest.TestCase):
    def test_rejects_private_loopback_and_metadata_addresses(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
        ]
        with patch("socket.getaddrinfo", return_value=records):
            with self.assertRaisesRegex(OSError, "non-public"):
                egress_proxy._resolve_target("rebind.example", 443)

    def test_resolves_once_and_returns_a_stable_address_list(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", 443)),
        ]
        with patch("socket.getaddrinfo", return_value=records) as resolve:
            addresses = egress_proxy._resolve_target("example.com", 443)
        resolve.assert_called_once()
        self.assertEqual(addresses, ["93.184.216.34", "93.184.216.35"])

    def test_pinned_connection_uses_validated_ip_not_a_second_dns_lookup(self):
        connection = egress_proxy._PinnedHTTPConnection(
            "example.com", 80, "93.184.216.34", timeout=7
        )
        with patch("agent_skill_check.evaluator.egress_proxy._open_pinned_socket") as connect:
            connection.connect()
        connect.assert_called_once_with("93.184.216.34", 80, 7)

    def test_tls_context_requires_certificate_and_hostname_validation(self):
        context = egress_proxy._tls_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)


class TestProxyForwarding(unittest.TestCase):
    def _servers(self):
        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
        proxy = egress_proxy._ThreadingServer(
            ("127.0.0.1", 0), egress_proxy._ProxyHandler
        )
        egress_proxy._ProxyHandler.allowlist = ("127.0.0.1",)
        egress_proxy._ProxyHandler.allow_private_targets = True
        threads = [
            threading.Thread(target=upstream.serve_forever, daemon=True),
            threading.Thread(target=proxy.serve_forever, daemon=True),
        ]
        for thread in threads:
            thread.start()
        return upstream, proxy, threads

    def _close_servers(self, upstream, proxy, threads):
        egress_proxy._ProxyHandler.allow_private_targets = False
        proxy.shutdown()
        upstream.shutdown()
        proxy.server_close()
        upstream.server_close()
        for thread in threads:
            thread.join(timeout=2)

    def test_forwards_bounded_http_post_body(self):
        upstream, proxy, threads = self._servers()
        try:
            connection = http.client.HTTPConnection(
                "127.0.0.1", proxy.server_address[1], timeout=5
            )
            connection.request(
                "POST",
                f"http://127.0.0.1:{upstream.server_address[1]}/echo",
                body=b"payload",
                headers={"Content-Length": "7"},
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"payload")
        finally:
            self._close_servers(upstream, proxy, threads)

    def test_rejects_duplicate_content_length(self):
        upstream, proxy, threads = self._servers()
        try:
            connection = http.client.HTTPConnection(
                "127.0.0.1", proxy.server_address[1], timeout=5
            )
            connection.putrequest(
                "POST",
                f"http://127.0.0.1:{upstream.server_address[1]}/echo",
                skip_host=True,
                skip_accept_encoding=True,
            )
            connection.putheader("Host", f"127.0.0.1:{upstream.server_address[1]}")
            connection.putheader("Content-Length", "7")
            connection.putheader("Content-Length", "7")
            connection.endheaders(b"payload")
            response = connection.getresponse()
            self.assertEqual(response.status, 400)
            self.assertIn(b"Conflicting Content-Length", response.read())
        finally:
            self._close_servers(upstream, proxy, threads)


class TestProxyContainer(unittest.TestCase):
    def test_starts_isolated_sidecar_and_publishes_allowlist(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        with patch("agent_skill_check.evaluator.docker_sandbox.subprocess.run", side_effect=fake_run):
            name = docker_sandbox._start_egress_proxy(
                docker_sandbox.Path("."),
                "agent-skill-check-test",
                "agent-skill-check-test-network",
                "image@sha256:test",
                ("api.example.com",),
                "65534:65534",
            )
        self.assertEqual(name, "agent-skill-check-test-proxy")
        self.assertEqual(calls[0][:5], ["docker", "network", "create", "--internal", "agent-skill-check-test-network"])
        self.assertIn("AGENT_SKILL_CHECK_EGRESS_ALLOWLIST=api.example.com", calls[1])
        self.assertIn("--cap-drop", calls[1])
        self.assertIn("ALL", calls[1])
        self.assertEqual(calls[2][-2:], ["agent-skill-check-test-network", "agent-skill-check-test-proxy"])
        self.assertEqual(calls[3][:4], ["docker", "exec", "agent-skill-check-test-proxy", "python"])

    def test_failed_network_attach_cleans_container_and_network(self):
        responses = [
            type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
            type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
            type("Result", (), {"returncode": 1, "stdout": "", "stderr": "attach failed"})(),
        ]
        with (
            patch("agent_skill_check.evaluator.docker_sandbox.subprocess.run", side_effect=responses),
            patch("agent_skill_check.evaluator.docker_sandbox._remove_container") as remove_container,
            patch("agent_skill_check.evaluator.docker_sandbox._remove_network") as remove_network,
        ):
            with self.assertRaisesRegex(OSError, "attach failed"):
                docker_sandbox._start_egress_proxy(
                    docker_sandbox.Path("."),
                    "agent-skill-check-test",
                    "agent-skill-check-test-network",
                    "image",
                    ("example.com",),
                    "65534:65534",
                )
        remove_container.assert_called_once_with("agent-skill-check-test-proxy")
        remove_network.assert_called_once_with("agent-skill-check-test-network")


if __name__ == "__main__":
    unittest.main()
