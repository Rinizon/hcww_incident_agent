from __future__ import annotations

import socket
import time
import unittest
from threading import Event, Thread
from unittest.mock import Mock, patch

from app.config import Settings
from app.diagnostic_transport import MAX_REDIRECTS, MAX_RESPONSE_BYTES, fetch_public_url
from app.diagnostics import DiagnosticEngine
from app.url_policy import URLPolicyError


ORIGIN = "https://hcww.net"
PUBLIC_ADDRESS = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))


class DiagnosticTransportTest(unittest.TestCase):
    @patch("app.diagnostic_transport._request_address")
    @patch("app.diagnostic_transport.socket.getaddrinfo")
    def test_disallowed_redirect_is_rejected_before_resolution(self, resolve, request):
        resolve.return_value = [PUBLIC_ADDRESS]
        request.return_value = (302, {}, "https://example.com/", b"")
        with self.assertRaisesRegex(URLPolicyError, "origin is not allowed"):
            fetch_public_url(ORIGIN, 2, (ORIGIN,))
        resolve.assert_called_once()
        request.assert_called_once()
        self.assertEqual(request.call_args.args[:3], ("hcww.net", "/", PUBLIC_ADDRESS))

    @patch("app.diagnostic_transport._request_address")
    @patch("app.diagnostic_transport.socket.getaddrinfo")
    def test_nonpublic_dns_answer_prevents_any_connection(self, resolve, request):
        nonpublic = (*PUBLIC_ADDRESS[:4], ("100.64.0.1", 443))
        resolve.return_value = [PUBLIC_ADDRESS, nonpublic]
        with self.assertRaisesRegex(URLPolicyError, "non-public address"):
            fetch_public_url(ORIGIN, 2, (ORIGIN,))
        request.assert_not_called()

    @patch("app.diagnostic_transport._request_address")
    @patch("app.diagnostic_transport.socket.getaddrinfo")
    def test_redirect_and_byte_limits(self, resolve, request):
        resolve.return_value = [PUBLIC_ADDRESS]
        request.return_value = (302, {}, "/again", b"")
        with self.assertRaisesRegex(URLPolicyError, "redirect limit"):
            fetch_public_url(ORIGIN, 2, (ORIGIN,))
        self.assertEqual(request.call_count, MAX_REDIRECTS + 1)

        request.return_value = (200, {}, None, b"x" * (MAX_RESPONSE_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "byte limit"):
            fetch_public_url(ORIGIN, 2, (ORIGIN,))

    @patch("app.diagnostic_transport._request_address")
    @patch("app.diagnostic_transport.socket.getaddrinfo")
    def test_marker_can_appear_past_the_persisted_excerpt(self, resolve, request):
        resolve.return_value = [PUBLIC_ADDRESS]
        request.return_value = (200, {}, None, b"x" * 2100 + b"expected marker")
        engine = DiagnosticEngine(Settings(env="development"))
        result = engine._run_http_check(ORIGIN, "expected marker")
        self.assertTrue(result["ok"])
        self.assertNotIn("expected marker", result["body_excerpt"])
        self.assertNotIn("inspected_body", result)

    @patch("app.diagnostic_transport.resolve_public_addresses")
    @patch("app.diagnostic_transport.ssl.create_default_context")
    def test_deadline_interrupts_a_trickling_response(self, create_context, resolve):
        # Substitute TLS only in this test so a local peer can exercise socket reads.
        context = Mock()
        create_context.return_value = context
        stop = Event()
        first, second = socket.socketpair()
        with first, second:
            connected = Mock(wraps=first)
            connected.__enter__ = Mock(return_value=connected)
            connected.__exit__ = Mock(return_value=False)
            connected.connect = Mock()
            context.wrap_socket.return_value = first
            resolve.return_value = [PUBLIC_ADDRESS]

            def respond():
                try:
                    second.settimeout(2)
                    second.recv(4096)
                    second.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                    while not stop.wait(0.02):
                        second.sendall(b"x")
                except OSError:
                    pass

            peer = Thread(target=respond, daemon=True)
            peer.start()
            try:
                start = time.monotonic()
                connected.dup.return_value = first.dup()
                with patch("app.diagnostic_transport.socket.socket", return_value=connected):
                    with self.assertRaisesRegex(TimeoutError, "deadline"):
                        fetch_public_url(ORIGIN, 0.25, (ORIGIN,))
                self.assertLess(time.monotonic() - start, 1)
            finally:
                stop.set()
                peer.join(timeout=2)
        self.assertEqual(context.wrap_socket.call_args.kwargs["server_hostname"], "hcww.net")


if __name__ == "__main__":
    unittest.main()
