"""Lightweight local HTTP client for pilot-proxy (Unix Domain Socket & loopback TCP)."""

from __future__ import annotations

import http.client
import json
import socket
from typing import Any, Dict, Optional

from ..common.errors import E_PROXY_UNAVAILABLE, ModelEdgeError


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 30.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class PilotProxyClient:
    """Thin client speaking REST to local pilot-proxy over Unix socket or loopback TCP."""

    def __init__(
        self,
        socket_path: Optional[str] = None,
        listen_addr: Optional[str] = None,
        timeout: float = 30.0,
    ) -> None:
        self.socket_path = socket_path
        self.listen_addr = listen_addr
        self.timeout = timeout

    def _connect(self) -> http.client.HTTPConnection:
        if self.listen_addr:
            host, _, port_str = self.listen_addr.rpartition(":")
            host = host or "127.0.0.1"
            return http.client.HTTPConnection(host, int(port_str), timeout=self.timeout)
        if not self.socket_path:
            raise ModelEdgeError(E_PROXY_UNAVAILABLE, "No pilot-proxy socket or listen address configured")
        return _UnixHTTPConnection(self.socket_path, timeout=self.timeout)

    def _request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        conn: Optional[http.client.HTTPConnection] = None
        try:
            conn = self._connect()
            headers: Dict[str, str] = {"Accept": "application/json"}
            payload = b""
            if body is not None:
                payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(payload))
            conn.request(method, path, body=payload if body is not None else None, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        except OSError as e:
            raise ModelEdgeError(
                E_PROXY_UNAVAILABLE,
                "Cannot connect to pilot-proxy ({0}): {1}".format(
                    self.listen_addr or self.socket_path, e
                ),
            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = {"message": raw.decode("utf-8", errors="replace")}

        if resp.status >= 400:
            code = data.get("code", "E_PROXY_ERROR") if isinstance(data, dict) else "E_PROXY_ERROR"
            msg = data.get("message", str(data)) if isinstance(data, dict) else str(data)
            raise ModelEdgeError(code=code, message=msg, http_status=resp.status)
        return data if isinstance(data, dict) else {"data": data}

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/health")

    def list_models(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/models")

    def get_model(self, asset_id: str) -> Dict[str, Any]:
        return self._request("GET", "/v1/models/{0}".format(asset_id))

    def start_model(self, asset_id: str, version_id: Optional[str] = None) -> Dict[str, Any]:
        body = {"version_id": version_id} if version_id else {}
        return self._request("POST", "/v1/models/{0}/start".format(asset_id), body=body)

    def stop_model(self, asset_id: str) -> Dict[str, Any]:
        return self._request("POST", "/v1/models/{0}/stop".format(asset_id), body={})
