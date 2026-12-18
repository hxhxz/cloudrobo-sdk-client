"""Local HTTP REST server for pilot-proxy (Unix Domain Socket + SO_PEERCRED, or 127.0.0.1 debug)."""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import socketserver
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Set, Tuple
from urllib.parse import urlparse

from ..common.errors import E_MODEL_NOT_FOUND, ModelEdgeError
from .manager import ModelManager

logger = logging.getLogger(__name__)

_MODEL_ACTION_RE = re.compile(r"^/v1/models/([^/]+)/(start|stop)$")
_MODEL_DETAIL_RE = re.compile(r"^/v1/models/([^/]+)$")


def _get_peer_cred(conn: socket.socket) -> Optional[Tuple[int, int, int]]:
    """Read Linux SO_PEERCRED (pid, uid, gid) on Unix domain socket when available."""
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return pid, uid, gid
    except OSError:
        return None


def _make_handler(manager: ModelManager, allowed_uids: Optional[Set[int]] = None):
    class PilotProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.info("pilot-proxy %s", format % args)

        def _send_json(self, status: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _check_peer_auth(self) -> bool:
            if allowed_uids is None:
                return True
            cred = _get_peer_cred(self.connection)
            if cred is None:
                return True
            _, uid, _ = cred
            if uid not in allowed_uids:
                self._send_json(403, {"code": "E_FORBIDDEN", "message": "Unauthorized local peer UID"})
                return False
            return True

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            data = self.rfile.read(length)
            try:
                parsed = json.loads(data.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                return {}

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_peer_auth():
                return
            path = urlparse(self.path).path.rstrip("/") or "/"
            try:
                if path == "/v1/health":
                    self._send_json(200, {"status": "ok"})
                    return
                if path == "/v1/models":
                    self._send_json(200, manager.list_models())
                    return
                m = _MODEL_DETAIL_RE.match(path)
                if m:
                    asset_id = m.group(1)
                    self._send_json(200, manager.get_model(asset_id))
                    return
                self._send_json(404, {"code": E_MODEL_NOT_FOUND, "message": "Route not found"})
            except ModelEdgeError as e:
                self._send_json(e.http_status, e.to_dict())
            except Exception as e:
                logger.exception("Unexpected error handling GET %s", path)
                self._send_json(500, {"code": "E_INTERNAL", "message": str(e)})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_peer_auth():
                return
            path = urlparse(self.path).path.rstrip("/") or "/"
            try:
                m = _MODEL_ACTION_RE.match(path)
                if not m:
                    self._send_json(404, {"code": E_MODEL_NOT_FOUND, "message": "Route not found"})
                    return
                asset_id, action = m.group(1), m.group(2)
                body = self._read_json_body()
                if action == "start":
                    res = manager.start_model(asset_id, version_id=body.get("version_id"))
                    self._send_json(200, res)
                    return
                if action == "stop":
                    res = manager.stop_model(asset_id)
                    self._send_json(200, res)
                    return
            except ModelEdgeError as e:
                self._send_json(e.http_status, e.to_dict())
            except Exception as e:
                logger.exception("Unexpected error handling POST %s", path)
                self._send_json(500, {"code": "E_INTERNAL", "message": str(e)})

    return PilotProxyHandler


class ThreadingTCPHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):  # type: ignore[no-untyped-def]
        conn, addr = super().get_request()
        # BaseHTTPRequestHandler expects a (host, port) tuple for client_address
        return conn, ("unix", 0)


def create_server(
    manager: ModelManager,
    socket_path: Optional[str] = None,
    listen_addr: Optional[str] = None,
    allowed_uids: Optional[Set[int]] = None,
) -> socketserver.BaseServer:
    """Create either a Unix Domain Socket server (default) or a 127.0.0.1 TCP server."""
    handler_cls = _make_handler(manager, allowed_uids=allowed_uids)
    if listen_addr:
        host, _, port_str = listen_addr.rpartition(":")
        host = host or "127.0.0.1"
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("pilot-proxy TCP mode must only bind loopback (127.0.0.1)")
        port = int(port_str)
        return ThreadingTCPHTTPServer((host, port), handler_cls)

    if not socket_path:
        raise ValueError("Either socket_path or listen_addr must be provided")
    sock_file = Path(socket_path)
    sock_file.parent.mkdir(parents=True, exist_ok=True)
    if sock_file.exists():
        sock_file.unlink()
    server = ThreadingUnixHTTPServer(str(sock_file), handler_cls)
    try:
        os.chmod(sock_file, 0o660)
    except OSError:
        pass
    return server
