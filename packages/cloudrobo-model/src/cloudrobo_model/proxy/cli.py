"""CLI entry point for the pilot-proxy local daemon."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from typing import List, Optional, Set

from ..common.config import load_edge_config
from .manager import ModelManager
from .server import create_server


def _parse_allowed_uids(raw: Optional[str]) -> Optional[Set[int]]:
    if not raw:
        return None
    uids: Set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if part:
            uids.add(int(part))
    return uids or None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="pilot-proxy", description="CloudRobo local model pilot-proxy daemon")
    parser.add_argument("--config", default=None, help="Path to edge config yaml")
    parser.add_argument("--home", default=None, help="pilot_proxy_home directory")
    parser.add_argument("--socket", default=None, help="Unix domain socket path (default)")
    parser.add_argument("--listen", default=None, help="Optional loopback TCP listen address (127.0.0.1:PORT)")
    parser.add_argument("--deviceid-helper", default=None, help="Absolute path to deviceid-helper binary")
    parser.add_argument("--robot-sn", default=None, help="Robot SN override")
    parser.add_argument("--allowed-uids", default=None, help="Comma-separated allowed peer UIDs for Unix socket")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [pilot-proxy] %(levelname)s: %(message)s",
    )

    cfg = load_edge_config(
        config_path=args.config,
        pilot_proxy_home=args.home,
        socket_path=args.socket,
        listen_addr=args.listen,
        deviceid_helper_path=args.deviceid_helper,
        robot_sn=args.robot_sn,
    )
    cfg.models_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cfg.models_dir, 0o700)
    except OSError:
        pass

    manager = ModelManager(config=cfg)
    server = create_server(
        manager=manager,
        socket_path=cfg.socket_path,
        listen_addr=cfg.listen_addr,
        allowed_uids=_parse_allowed_uids(args.allowed_uids),
    )

    def _shutdown(signum, _frame):  # type: ignore[no-untyped-def]
        logging.getLogger("pilot-proxy").info("Received signal %s, shutting down", signum)
        server.shutdown()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    endpoint = cfg.listen_addr if cfg.listen_addr else "unix://{0}".format(cfg.socket_path)
    logging.getLogger("pilot-proxy").info("Listening on %s (home=%s)", endpoint, cfg.pilot_proxy_home)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
