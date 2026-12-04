from __future__ import annotations

import http.client
import ipaddress
import os
import select
import socket
import socketserver
import ssl
import urllib.parse

ALLOWLIST_ENV = "AGENT_SKILL_CHECK_EGRESS_ALLOWLIST"
MAX_HEADER_BYTES = 64 * 1024
MAX_REQUEST_BODY = 1024 * 1024
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def _normalize_host(host: str) -> str:
    value = (host or "").strip().lower().rstrip(".")
    if not value:
        return ""
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def host_allowed(host: str, allowlist) -> bool:
    normalized = _normalize_host(host)
    if not normalized:
        return False
    for item in allowlist:
        allowed = _normalize_host(str(item))
        if allowed and (normalized == allowed or normalized.endswith("." + allowed)):
            return True
    return False


def _split_host_port(value: str, default_port: int) -> tuple[str, int]:
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ValueError("invalid IPv6 authority")
        host = value[1:end]
        remainder = value[end + 1:]
        port = int(remainder[1:]) if remainder.startswith(":") else default_port
        return host, port
    if value.count(":") == 1:
        host, raw_port = value.rsplit(":", 1)
        return host, int(raw_port)
    return value, default_port


def _is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_global


def _resolve_target(host: str, port: int, *, allow_private: bool = False) -> list[str]:
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError(f"target DNS resolution failed: {host}") from exc
    addresses = []
    for family, _, _, _, sockaddr in records:
        if family not in {socket.AF_INET, socket.AF_INET6}:
            continue
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise OSError(f"target has no IP address: {host}")
    if not allow_private and any(not _is_public_address(item) for item in addresses):
        raise OSError("target resolves to a non-public or special-purpose IP address")
    return addresses


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def _open_pinned_socket(
    address: str, port: int, timeout: float | None = 15
) -> socket.socket:
    return socket.create_connection((address, port), timeout=timeout)


def _wrap_tls(raw: socket.socket, host: str) -> ssl.SSLSocket:
    return _tls_context().wrap_socket(raw, server_hostname=host)


def _verify_tls_target(host: str, address: str, port: int) -> None:
    raw = _open_pinned_socket(address, port)
    try:
        wrapped = _wrap_tls(raw, host)
    except Exception:
        raw.close()
        raise
    wrapped.close()


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, address, **kwargs):
        super().__init__(host, port, **kwargs)
        self._pinned_address = address

    def connect(self):
        self.sock = _open_pinned_socket(self._pinned_address, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, **kwargs):
        super().__init__(host, port, context=_tls_context(), **kwargs)
        self._pinned_address = address

    def connect(self):
        raw = _open_pinned_socket(self._pinned_address, self.port, self.timeout)
        self.sock = _wrap_tls(raw, self.host)


class _ProxyHandler(socketserver.StreamRequestHandler):
    allowlist = ()
    allow_private_targets = False

    def _deny(self, status: int, message: str):
        body = (message + "\n").encode("utf-8")
        self.wfile.write(
            f"HTTP/1.1 {status} {message}\r\n".encode("ascii")
            + b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )

    def _resolve_allowed(self, host: str, port: int) -> list[str]:
        if not host_allowed(host, self.allowlist):
            raise PermissionError("Forbidden by skill egress allowlist")
        return _resolve_target(
            host,
            port,
            allow_private=self.allow_private_targets,
        )

    def handle(self):
        try:
            request_line = self.rfile.readline(MAX_HEADER_BYTES)
            if not request_line or len(request_line) >= MAX_HEADER_BYTES:
                return
            method, target, version = request_line.decode("latin-1").strip().split(" ", 2)
            headers = []
            total = len(request_line)
            while True:
                line = self.rfile.readline(MAX_HEADER_BYTES)
                total += len(line)
                if total > MAX_HEADER_BYTES:
                    self._deny(431, "Request Header Fields Too Large")
                    return
                if line in (b"\r\n", b"\n", b""):
                    break
                name, _, value = line.decode("latin-1").partition(":")
                if name.lower() != "proxy-connection":
                    headers.append((name.strip(), value.strip()))
            if method.upper() == "CONNECT":
                self._connect(target)
            else:
                self._forward(method, target, version, headers)
        except PermissionError:
            self._deny(403, "Forbidden by skill egress allowlist")
        except (OSError, ssl.SSLError):
            self._deny(502, "Target address or TLS validation failed")
        except (ValueError, UnicodeDecodeError, http.client.HTTPException):
            self._deny(400, "Invalid proxy request")

    def _connect(self, authority: str):
        host, port = _split_host_port(authority, 443)
        addresses = self._resolve_allowed(host, port)
        address = addresses[0]
        _verify_tls_target(host, address, port)
        upstream = _open_pinned_socket(address, port)
        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            sockets = [self.connection, upstream]
            while True:
                readable, _, _ = select.select(sockets, [], [], 30)
                if not readable:
                    return
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    destination = upstream if source is self.connection else self.connection
                    destination.sendall(data)
        finally:
            upstream.close()

    def _forward(self, method: str, target: str, version: str, headers):
        parsed = urllib.parse.urlsplit(target)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            self._deny(400, "Absolute proxy URL required")
            return
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        address = self._resolve_allowed(parsed.hostname, port)[0]
        connection_class = (
            _PinnedHTTPSConnection if parsed.scheme == "https" else _PinnedHTTPConnection
        )
        content_lengths = [
            value for name, value in headers if name.lower() == "content-length"
        ]
        if len(content_lengths) > 1:
            self._deny(400, "Conflicting Content-Length headers")
            return
        if any(name.lower() == "transfer-encoding" for name, _ in headers):
            self._deny(501, "Transfer-Encoding is not supported")
            return
        if any(
            name.lower() == "expect" and "100-continue" in value.lower()
            for name, value in headers
        ):
            self._deny(417, "Expectation Failed")
            return
        body = b""
        if content_lengths:
            try:
                length = int(content_lengths[0])
            except ValueError:
                self._deny(400, "Invalid Content-Length")
                return
            if length < 0 or length > MAX_REQUEST_BODY:
                self._deny(413, "Request Entity Too Large")
                return
            body = self.rfile.read(length)
            if len(body) != length:
                self._deny(400, "Incomplete request body")
                return

        upstream = connection_class(
            parsed.hostname,
            port,
            address=address,
            timeout=15,
        )
        path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        try:
            upstream.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            has_host = False
            for name, value in headers:
                if name.lower() in HOP_BY_HOP_HEADERS:
                    continue
                if name.lower() == "host":
                    has_host = True
                upstream.putheader(name, value)
            if not has_host:
                upstream.putheader("Host", parsed.netloc)
            upstream.endheaders(body)
            response = upstream.getresponse()
            self.wfile.write(
                f"HTTP/1.1 {response.status} {response.reason}\r\n".encode("latin-1")
            )
            for name, value in response.getheaders():
                if name.lower() not in {"connection", "proxy-connection", "transfer-encoding"}:
                    self.wfile.write(f"{name}: {value}\r\n".encode("latin-1"))
            self.wfile.write(b"Connection: close\r\n\r\n")
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
            self.wfile.flush()
        finally:
            upstream.close()


class _ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(port: int = 8080, allowlist=()) -> None:
    _ProxyHandler.allowlist = tuple(allowlist)
    with _ThreadingServer(("0.0.0.0", port), _ProxyHandler) as server:
        server.serve_forever()


def main():
    raw = os.environ.get(ALLOWLIST_ENV, "")
    allowlist = tuple(item.strip().lower() for item in raw.split(",") if item.strip())
    if not allowlist:
        raise SystemExit("egress allowlist is empty")
    serve(allowlist=allowlist)


if __name__ == "__main__":
    main()
