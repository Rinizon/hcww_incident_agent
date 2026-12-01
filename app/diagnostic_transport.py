from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from concurrent.futures import Future, TimeoutError as FutureTimeout
from http.client import HTTPSConnection
from threading import BoundedSemaphore, Thread, Timer
from urllib.parse import urljoin, urlsplit

from app.url_policy import URLPolicyError, validate_public_url


MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 256 * 1024
DNS_SLOTS = BoundedSemaphore(4)
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("Diagnostic probe deadline exceeded")
    return seconds


def resolve_public_addresses(hostname: str, deadline: float) -> list[tuple]:
    if not DNS_SLOTS.acquire(blocking=False):
        raise TimeoutError("Diagnostic DNS capacity exhausted")
    result = Future()

    def resolve() -> None:
        try:
            result.set_result(socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM))
        except Exception as exc:
            result.set_exception(exc)
        finally:
            DNS_SLOTS.release()

    resolver = Thread(target=resolve, name="diagnostic-dns", daemon=True)
    try:
        resolver.start()
    except Exception:
        DNS_SLOTS.release()
        raise
    try:
        addresses = result.result(timeout=remaining(deadline))
    except FutureTimeout as exc:
        raise TimeoutError("Diagnostic DNS deadline exceeded") from exc
    if not addresses:
        raise URLPolicyError("Diagnostic URL has no DNS addresses")
    for _, _, _, _, endpoint in addresses:
        address = ipaddress.ip_address(endpoint[0])
        if isinstance(address, ipaddress.IPv6Address):
            address = address.ipv4_mapped or address
        if (
            not address.is_global or address.is_multicast or address.is_reserved
            or (isinstance(address, ipaddress.IPv6Address)
                and (address.sixtofour is not None or address.teredo is not None))
        ):
            raise URLPolicyError("Diagnostic URL resolves to a non-public address")
    return addresses


def _shutdown(connection: socket.socket) -> None:
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _request_address(
    hostname: str, target: str, address: tuple, deadline: float
) -> tuple[int, dict, str | None, bytes]:
    family, kind, protocol, _, endpoint = address
    with socket.socket(family, kind, protocol) as connection:
        # TLS takes ownership of the original descriptor. Keep a duplicate
        # so the deadline can interrupt slow headers and trickling bodies.
        with connection.dup() as watchdog_socket:
            watchdog = Timer(remaining(deadline), _shutdown, args=(watchdog_socket,))
            watchdog.daemon = True
            watchdog.start()
            try:
                connection.settimeout(remaining(deadline))
                connection.connect(endpoint)
                connection.settimeout(remaining(deadline))
                context = ssl.create_default_context()
                with context.wrap_socket(connection, server_hostname=hostname) as secured:
                    client = HTTPSConnection(hostname, context=context)
                    client.sock = secured
                    try:
                        client.request("GET", target, headers={
                            "User-Agent": "hcww-incident-agent/0.1",
                            "Connection": "close",
                        })
                        with client.getresponse() as response:
                            location = response.getheader("Location")
                            body = b""
                            if response.status not in REDIRECT_STATUSES or location is None:
                                if response.length is not None and response.length > MAX_RESPONSE_BYTES:
                                    raise ValueError("Diagnostic response exceeds byte limit")
                                body = response.read(MAX_RESPONSE_BYTES + 1)
                            remaining(deadline)
                            return response.status, dict(response.getheaders()), location, body
                    finally:
                        client.close()
            except OSError:
                remaining(deadline)
                raise
            finally:
                watchdog.cancel()
                watchdog.join()


def fetch_public_url(
    url: str, timeout_seconds: float, allowed_origins: tuple[str, ...]
) -> dict:
    start = time.monotonic()
    deadline = start + timeout_seconds
    for hop in range(MAX_REDIRECTS + 1):
        validate_public_url(url, allowed_origins, "diagnostic URL policy")
        parsed = urlsplit(url)
        hostname = parsed.hostname
        assert hostname is not None
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        addresses = resolve_public_addresses(hostname, deadline)
        for index, address in enumerate(addresses):
            try:
                status, headers, location, body = _request_address(
                    hostname, target, address, deadline
                )
                break
            except (ConnectionError, TimeoutError):
                remaining(deadline)
                if index == len(addresses) - 1:
                    raise
        if status in REDIRECT_STATUSES and location is not None:
            if hop == MAX_REDIRECTS:
                raise URLPolicyError("Diagnostic redirect limit exceeded")
            url = urljoin(url, location)
            continue
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("Diagnostic response exceeds byte limit")
        text = body.decode("utf-8", errors="replace")
        return {
            "ok": 200 <= status < 300,
            "status_code": status,
            "final_url": url,
            "headers": headers,
            "body_excerpt": text[:2000],
            "inspected_body": text,
            "latency_ms": int((time.monotonic() - start) * 1000),
        }
    raise AssertionError("Redirect limit was not enforced")
