"""Edge configuration for pilot-proxy and cloudrobo-model CLI.

Zero dependency on hw-cloudrobo-core so pilot-proxy stays lightweight on Z200 (Py3.8).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

DEFAULT_PILOT_PROXY_HOME = "/var/lib/pilot-proxy"
DEFAULT_SOCKET_PATH = "/run/pilot-proxy/proxy.sock"
DEFAULT_DEVICEID_HELPER = "/usr/local/libexec/cloudrobo/deviceid-helper"
DEFAULT_EDGE_CONFIG_PATH = "/etc/cloudrobo/edge.yaml"


@dataclass
class EdgeConfig:
    pilot_proxy_home: Path
    socket_path: str
    listen_addr: Optional[str]
    deviceid_helper_path: str
    robot_sn: str
    config_path: Path

    @property
    def models_dir(self) -> Path:
        return self.pilot_proxy_home / "models"

    @property
    def state_file(self) -> Path:
        return self.pilot_proxy_home / "state.json"


def _load_yaml_file(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError):
        return {}


def resolve_edge_config_path(config_path: Optional[str] = None) -> Path:
    if config_path:
        return Path(config_path)
    env_path = os.environ.get("CLOUDROBO_EDGE_CONFIG")
    if env_path:
        return Path(env_path)
    system_path = Path(DEFAULT_EDGE_CONFIG_PATH)
    if system_path.exists():
        return system_path
    return Path.home() / ".cloudrobo" / "edge.yaml"


def load_edge_config(
    config_path: Optional[str] = None,
    pilot_proxy_home: Optional[str] = None,
    socket_path: Optional[str] = None,
    listen_addr: Optional[str] = None,
    deviceid_helper_path: Optional[str] = None,
    robot_sn: Optional[str] = None,
) -> EdgeConfig:
    """Load edge configuration with precedence: explicit arg > env var > config file > default."""
    cfg_path = resolve_edge_config_path(config_path)
    data = _load_yaml_file(cfg_path)
    edge_sec = data.get("edge", data) if isinstance(data, dict) else {}

    home_str = (
        pilot_proxy_home
        or os.environ.get("PILOT_PROXY_HOME")
        or edge_sec.get("pilot_proxy_home")
        or DEFAULT_PILOT_PROXY_HOME
    )
    sock_str = (
        socket_path
        or os.environ.get("PILOT_PROXY_SOCKET")
        or edge_sec.get("socket_path")
        or DEFAULT_SOCKET_PATH
    )
    listen_str = (
        listen_addr
        or os.environ.get("PILOT_PROXY_LISTEN")
        or edge_sec.get("listen_addr")
        or None
    )
    helper_str = (
        deviceid_helper_path
        or os.environ.get("CLOUDROBO_DEVICEID_HELPER")
        or edge_sec.get("deviceid_helper_path")
        or DEFAULT_DEVICEID_HELPER
    )
    sn_str = (
        robot_sn
        if robot_sn is not None
        else (
            os.environ.get("CLOUDROBO_ROBOT_SN")
            or edge_sec.get("robot_sn")
            or ""
        )
    )

    return EdgeConfig(
        pilot_proxy_home=Path(home_str),
        socket_path=str(sock_str),
        listen_addr=str(listen_str) if listen_str else None,
        deviceid_helper_path=str(helper_str),
        robot_sn=str(sn_str).strip(),
        config_path=cfg_path,
    )


def save_robot_sn(robot_sn: str, config_path: Optional[str] = None) -> Path:
    """Persist user-supplied robot_sn into edge config file."""
    cfg_path = resolve_edge_config_path(config_path)
    data = _load_yaml_file(cfg_path)
    if not isinstance(data, dict):
        data = {}
    edge_sec = data.setdefault("edge", {})
    if not isinstance(edge_sec, dict):
        edge_sec = {}
        data["edge"] = edge_sec
    edge_sec["robot_sn"] = robot_sn.strip()

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(data, f, allow_unicode=True, default_flow_style=False)
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass
    return cfg_path
