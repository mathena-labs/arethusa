"""Optional loopback reverse proxy.

The proxy rewrites an outgoing LLM request body before forwarding it to one
configured upstream. It is not an open proxy and it does not terminate TLS
for arbitrary hosts. Authorization headers are forwarded and never logged.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from arethusa.checks import redact_text
from arethusa.config import Settings, load_settings
from arethusa.rules import load_rules

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_DEFAULT_HOSTS = _LOOPBACK | {
    "api.openai.com",
    "api.anthropic.com",
    "api.groq.com",
    "api.mistral.ai",
    "api.x.ai",
    "openrouter.ai",
    "generativelanguage.googleapis.com",
}
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}
_MAX_BODY = 1_500_000


class ProxyError(Exception):
    """A proxy setting that should exit 1 before the socket opens."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class Listen:
    host: str
    port: int


@dataclass(frozen=True)
class Upstream:
    scheme: str
    host: str
    port: int | None
    origin: str


@dataclass(frozen=True)
class RedactionEvent:
    method: str
    path: str
    rule_ids: tuple[str, ...]

    @property
    def count(self) -> int:
        return len(self.rule_ids)

    def line(self) -> str:
        target = self.path.split("?", 1)[0]
        if not self.rule_ids:
            return f"Arethusa proxy: forwarded {self.method} {target}"
        ids = ", ".join(sorted(set(self.rule_ids)))
        noun = "value" if self.count == 1 else "values"
        return f"Arethusa proxy: redacted {self.count} {noun} from {self.method} {target} ({ids})"


def parse_listen(value: str) -> Listen:
    host, port = _split_host_port(value, default_port=8765)
    if host not in _LOOPBACK:
        raise ProxyError("the proxy only binds to loopback (127.0.0.1, localhost, or ::1)")
    if host == "localhost":
        host = "127.0.0.1"
    return Listen(host=host, port=port)


def parse_upstream(value: str, allow_hosts: set[str] | None = None) -> Upstream:
    parts = urlsplit(value.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ProxyError("upstream must be an http or https URL with a host")
    host = parts.hostname.lower()
    allowed = set(_DEFAULT_HOSTS)
    if allow_hosts:
        allowed.update(item.lower() for item in allow_hosts)
    if host not in allowed:
        raise ProxyError(
            f"upstream host {host} is not in the allow list. Pass --allow-host {host} if you mean this host."
        )
    if parts.scheme != "https" and host not in _LOOPBACK:
        raise ProxyError("non-loopback upstreams must use https")
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    return Upstream(scheme=parts.scheme, host=host, port=parts.port, origin=origin)


def redact_body(body: bytes, settings: Settings | None = None) -> tuple[bytes, tuple[str, ...]]:
    """Return a body safe to forward and the rule ids that fired."""
    if b"\x00" in body[:8192]:
        return body, ()
    if len(body) > _MAX_BODY:
        raise ProxyError("request body exceeds 1.5 MB")
    text = body.decode("utf-8", errors="replace")
    active = settings or load_settings()
    redacted, inspection = redact_text(
        text,
        path="request body",
        kind="request",
        rules=load_rules(),
        settings=active,
    )
    return redacted.encode("utf-8"), tuple(hit.rule_id for hit in inspection.hits)


def build_server(
    listen: Listen,
    upstream: Upstream,
    *,
    settings: Settings | None = None,
    on_event=None,
) -> ThreadingHTTPServer:
    active = settings or load_settings()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            self._forward()

        def do_POST(self) -> None:  # noqa: N802
            self._forward()

        def do_PUT(self) -> None:  # noqa: N802
            self._forward()

        def do_PATCH(self) -> None:  # noqa: N802
            self._forward()

        def do_DELETE(self) -> None:  # noqa: N802
            self._forward()

        def do_CONNECT(self) -> None:  # noqa: N802
            self.send_error(405, "Arethusa does not open tunnels")

        def log_message(self, fmt: str, *args) -> None:
            return

        def _forward(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > _MAX_BODY:
                self.send_error(413, "request body exceeds 1.5 MB")
                return
            raw = self.rfile.read(length) if length else b""
            try:
                body, rule_ids = redact_body(raw, active)
            except ProxyError as exc:
                self.send_error(400, str(exc))
                return
            event = RedactionEvent(self.command, self.path, rule_ids)
            if on_event is not None:
                on_event(event.line())
            headers = {
                key: value
                for key, value in self.headers.items()
                if key.lower() not in _HOP_BY_HOP
            }
            headers["Host"] = upstream.host if upstream.port is None else f"{upstream.host}:{upstream.port}"
            request = Request(
                upstream.origin + self.path,
                data=body if body else None,
                headers=headers,
                method=self.command,
            )
            try:
                with build_opener(_NoRedirect()).open(request, timeout=60) as response:
                    status = response.status
                    payload = response.read()
                    response_headers = response.headers
            except HTTPError as exc:
                status = exc.code
                payload = exc.read()
                response_headers = exc.headers
            except URLError:
                message = b'{"error":"upstream request failed"}'
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(message)))
                self.end_headers()
                self.wfile.write(message)
                return
            self.send_response(status)
            for key, value in response_headers.items():
                if key.lower() in _HOP_BY_HOP:
                    continue
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    class _Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if listen.host == "::1" else socket.AF_INET

    return _Server((listen.host, listen.port), Handler)


def serve(listen: Listen, upstream: Upstream, settings: Settings | None = None) -> None:
    def _print(line: str) -> None:
        print(line, flush=True)

    server = build_server(listen, upstream, settings=settings, on_event=_print)
    host, port = server.server_address[:2]
    shown = f"[{host}]" if ":" in str(host) else str(host)
    print(f"Arethusa proxy listening on http://{shown}:{port}", flush=True)
    print(f"Upstream {upstream.origin}", flush=True)
    print(
        "Defensive use only. Loopback reverse proxy. Bodies are redacted in memory and are not logged or uploaded.",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _split_host_port(value: str, default_port: int) -> tuple[str, int]:
    text = value.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port_text = rest[1:] if rest.startswith(":") else str(default_port)
    elif text.count(":") == 1:
        host, port_text = text.split(":", 1)
    else:
        host, port_text = text, str(default_port)
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ProxyError(f"invalid port in {value}") from exc
    if not 0 <= port <= 65535:
        raise ProxyError(f"invalid port in {value}")
    return host.strip().lower(), port
