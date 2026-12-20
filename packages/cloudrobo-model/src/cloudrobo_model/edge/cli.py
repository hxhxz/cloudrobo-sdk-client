"""Click command group `cloudrobo model` for edge operations (install/start/stop/status/list)."""

from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path
from typing import Optional

import click

from ..common.config import load_edge_config, save_robot_sn
from ..common.errors import ModelEdgeError
from ..proxy.runtime import LicenseRuntimeAdapter
from .installer import install_package
from .proxy_client import PilotProxyClient


def _ensure_utf8_console() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        if hasattr(sys.stdout, "isatty") and sys.stdout.isatty():
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
    except Exception:
        pass
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _is_verbose() -> bool:
    if "--verbose" in sys.argv or "-v" in sys.argv:
        return True
    env_val = (os.environ.get("CLOUDROBO_VERBOSE") or "").strip().lower()
    if env_val in ("1", "true", "yes"):
        return True
    ctx = click.get_current_context(silent=True)
    while ctx is not None:
        if isinstance(ctx.params, dict) and ctx.params.get("verbose"):
            return True
        ctx = ctx.parent
    return False


def _build_config_and_client(
    config_path: Optional[str],
    home: Optional[str],
    socket_path: Optional[str],
    listen_addr: Optional[str],
) -> tuple:
    cfg = load_edge_config(
        config_path=config_path,
        pilot_proxy_home=home,
        socket_path=socket_path,
        listen_addr=listen_addr,
    )
    client = PilotProxyClient(socket_path=cfg.socket_path, listen_addr=cfg.listen_addr)
    return cfg, client


def _exit_on_error(err: ModelEdgeError) -> None:
    click.echo("[{0}] {1}".format(err.code, err.message), err=True)
    if _is_verbose():
        if err.details:
            click.echo(
                "Details: {0}".format(json.dumps(err.details, ensure_ascii=False, default=str)),
                err=True,
            )
        traceback.print_exc()
    sys.exit(1)


@click.group()
def model() -> None:
    """端侧离线模型管理命令组 (install/start/stop/status/list)"""
    _ensure_utf8_console()


@model.command("install")
@click.option("--package-dir", required=True, type=click.Path(exists=True, file_okay=False), help="离线包目录路径")
@click.option("--config", "config_path", default=None, help="端侧配置文件路径")
@click.option("--home", default=None, help="pilot_proxy_home 目录")
@click.option("--socket", "socket_path", default=None, help="pilot-proxy Unix Socket 路径")
@click.option("--listen", "listen_addr", default=None, help="pilot-proxy 本地 TCP 地址 (127.0.0.1:PORT)")
@click.option("--require-proxy", is_flag=True, default=False, help="要求 pilot-proxy 在线确认可见")
@click.option("--skip-runtime-ver", is_flag=True, default=False, help="跳过 dlopen 检查 wb_ver（跨架构预装时）")
@click.option("--json-output", "as_json", is_flag=True, default=False, help="以 JSON 格式输出")
def install_cmd(
    package_dir: str,
    config_path: Optional[str],
    home: Optional[str],
    socket_path: Optional[str],
    listen_addr: Optional[str],
    require_proxy: bool,
    skip_runtime_ver: bool,
    as_json: bool,
) -> None:
    """校验并离线安装模型包到本地目录（不解密、不启动）"""
    cfg, client = _build_config_and_client(config_path, home, socket_path, listen_addr)
    wb_ver_fn = None if skip_runtime_ver else LicenseRuntimeAdapter().get_wb_ver
    try:
        res = install_package(
            package_dir=Path(package_dir),
            config=cfg,
            proxy_client=client,
            runtime_wb_ver_fn=wb_ver_fn,
            require_proxy=require_proxy,
        )
    except ModelEdgeError as e:
        _exit_on_error(e)
        return

    if as_json:
        click.echo(
            json.dumps(
                {
                    "asset_id": res.asset_id,
                    "version_id": res.version_id,
                    "install_dir": str(res.install_dir),
                    "idempotent": res.idempotent,
                    "proxy_visible": res.proxy_visible,
                    "proxy_warning": res.proxy_warning,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return

    tag = " (already installed, idempotent)" if res.idempotent else ""
    click.echo("Installed {0}@{1} -> {2}{3}".format(res.asset_id, res.version_id, res.install_dir, tag))
    if res.proxy_warning:
        click.echo("Warning: {0}".format(res.proxy_warning), err=True)


@model.command("start")
@click.option("--asset-id", required=True, help="模型资产 ID")
@click.option("--version-id", default=None, help="指定启动的版本号（默认最新已安装版本）")
@click.option("--config", "config_path", default=None, help="端侧配置文件路径")
@click.option("--socket", "socket_path", default=None, help="pilot-proxy Unix Socket 路径")
@click.option("--listen", "listen_addr", default=None, help="pilot-proxy 本地 TCP 地址")
@click.option("--json-output", "as_json", is_flag=True, default=False, help="以 JSON 格式输出")
def start_cmd(
    asset_id: str,
    version_id: Optional[str],
    config_path: Optional[str],
    socket_path: Optional[str],
    listen_addr: Optional[str],
    as_json: bool,
) -> None:
    """通过本机 pilot-proxy 校验、解封并启动模型"""
    _, client = _build_config_and_client(config_path, None, socket_path, listen_addr)
    try:
        res = client.start_model(asset_id, version_id=version_id)
    except ModelEdgeError as e:
        _exit_on_error(e)
        return

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        click.echo(
            "Started {0}: State={1}  PID={2}  Version={3}".format(
                asset_id, res.get("state"), res.get("pid"), res.get("running_version")
            )
        )


@model.command("stop")
@click.option("--asset-id", required=True, help="模型资产 ID")
@click.option("--config", "config_path", default=None, help="端侧配置文件路径")
@click.option("--socket", "socket_path", default=None, help="pilot-proxy Unix Socket 路径")
@click.option("--listen", "listen_addr", default=None, help="pilot-proxy 本地 TCP 地址")
@click.option("--json-output", "as_json", is_flag=True, default=False, help="以 JSON 格式输出")
def stop_cmd(
    asset_id: str,
    config_path: Optional[str],
    socket_path: Optional[str],
    listen_addr: Optional[str],
    as_json: bool,
) -> None:
    """停止运行中的模型"""
    _, client = _build_config_and_client(config_path, None, socket_path, listen_addr)
    try:
        res = client.stop_model(asset_id)
    except ModelEdgeError as e:
        _exit_on_error(e)
        return

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        click.echo("Stopped {0}: State={1}".format(asset_id, res.get("state")))


@model.command("status")
@click.option("--asset-id", required=True, help="模型资产 ID")
@click.option("--config", "config_path", default=None, help="端侧配置文件路径")
@click.option("--socket", "socket_path", default=None, help="pilot-proxy Unix Socket 路径")
@click.option("--listen", "listen_addr", default=None, help="pilot-proxy 本地 TCP 地址")
@click.option("--json-output", "as_json", is_flag=True, default=False, help="以 JSON 格式输出")
def status_cmd(
    asset_id: str,
    config_path: Optional[str],
    socket_path: Optional[str],
    listen_addr: Optional[str],
    as_json: bool,
) -> None:
    """查看单个已安装模型的版本与运行状态"""
    _, client = _build_config_and_client(config_path, None, socket_path, listen_addr)
    try:
        res = client.get_model(asset_id)
    except ModelEdgeError as e:
        _exit_on_error(e)
        return

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        click.echo(
            "Installed: {0}  Running: {1}  State: {2}  Expires: {3}".format(
                res.get("installed_version") or "-",
                res.get("running_version") or "-",
                res.get("state") or "-",
                res.get("expires_at") or "-",
            )
        )


@model.command("list")
@click.option("--config", "config_path", default=None, help="端侧配置文件路径")
@click.option("--socket", "socket_path", default=None, help="pilot-proxy Unix Socket 路径")
@click.option("--listen", "listen_addr", default=None, help="pilot-proxy 本地 TCP 地址")
@click.option("--json-output", "as_json", is_flag=True, default=False, help="以 JSON 格式输出")
def list_cmd(
    config_path: Optional[str],
    socket_path: Optional[str],
    listen_addr: Optional[str],
    as_json: bool,
) -> None:
    """列出本机已安装的所有模型"""
    _, client = _build_config_and_client(config_path, None, socket_path, listen_addr)
    try:
        res = client.list_models()
    except ModelEdgeError as e:
        _exit_on_error(e)
        return

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return

    models = res.get("models", [])
    if not models:
        click.echo("No models installed.")
        return
    for item in models:
        click.echo(
            "{0}  Installed: {1}  Running: {2}  State: {3}  Expires: {4}".format(
                item.get("asset_id"),
                item.get("installed_version") or "-",
                item.get("running_version") or "-",
                item.get("state") or "-",
                item.get("expires_at") or "-",
            )
        )


@model.command("set-sn")
@click.argument("robot_sn")
@click.option("--config", "config_path", default=None, help="端侧配置文件路径")
def set_sn_cmd(robot_sn: str, config_path: Optional[str]) -> None:
    """设置本机 robot_sn（用户手动配置，用于启动时与授权 AAD 核对）"""
    if not robot_sn.strip():
        click.echo("robot_sn cannot be empty", err=True)
        sys.exit(1)
    saved = save_robot_sn(robot_sn.strip(), config_path=config_path)
    click.echo("Saved robot_sn={0} to {1}".format(robot_sn.strip(), saved))
