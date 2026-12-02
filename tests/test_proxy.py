"""The proxy must strip fixture secrets before the request leaves the machine."""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

import pytest

from arethusa.config import Settings
from arethusa.proxy import ProxyError, build_server, parse_listen, parse_upstream, redact_body


def test_upstream_policy() -> None:
    assert parse_upstream("https://api.openai.com").host == "api.openai.com"
    assert parse_upstream("http://127.0.0.1:9").host == "127.0.0.1"
    with pytest.raises(ProxyError):
        parse_listen("0.0.0.0:8765")
    with pytest.raises(ProxyError):
        parse_upstream("http://api.openai.com")
    with pytest.raises(ProxyError):
        parse_upstream("https://evil.example")
    allowed = parse_upstream("https://llm.internal.test", {"llm.internal.test"})
    assert allowed.host == "llm.internal.test"


def test_redact_body_hides_fixture(secrets: dict[str, str]) -> None:
    body = json.dumps({"messages": [{"content": f"leak {secrets['github']}"}]}).encode()
    redacted, rule_ids = redact_body(body, Settings())
    text = redacted.decode()
    assert secrets["github"] not in text
    assert "[REDACTED:github-personal-access-token]" in text
    assert "ARETHUSA-SECRET-003" in rule_ids


def test_proxy_forwards_redacted_body_and_keeps_authorization(secrets: dict[str, str]) -> None:
    token = secrets["github"]
    email = secrets["email"]
    header = "Bearer header-token-not-in-body-0123456789"
    received: dict[str, object] = {}

    class Upstream(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            received["body"] = self.rfile.read(length)
            received["auth"] = self.headers.get("Authorization")
            payload = b'{"id":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt: str, *args) -> None:
            return

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    logs: list[str] = []
    proxy = build_server(
        parse_listen("127.0.0.1:0"),
        parse_upstream(f"http://127.0.0.1:{upstream.server_address[1]}"),
        settings=Settings(),
        on_event=logs.append,
    )
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    try:
        body = json.dumps({"messages": [{"role": "user", "content": f"{token} {email}"}]}).encode()
        request = Request(
            f"http://127.0.0.1:{proxy.server_address[1]}/v1/chat/completions",
            data=body,
            headers={"Authorization": header, "Content-Type": "application/json"},
        )
        with urlopen(request, timeout=5) as response:
            assert response.status == 200
            assert b"ok" in response.read()
        forwarded = received["body"].decode()
        assert token not in forwarded
        assert email not in forwarded
        assert "[REDACTED:github-personal-access-token]" in forwarded
        assert "[REDACTED:email-address]" in forwarded
        assert received["auth"] == header
        log_text = "\n".join(logs)
        assert token not in log_text
        assert email not in log_text
        assert header not in log_text
        assert "ARETHUSA-SECRET-003" in log_text

        with socket.create_connection(("127.0.0.1", proxy.server_address[1]), timeout=5) as sock:
            sock.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            sock.settimeout(5)
            reply = sock.recv(256)
        assert b"405" in reply
    finally:
        proxy.shutdown()
        upstream.shutdown()
        proxy.server_close()
        upstream.server_close()
