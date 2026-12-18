"""Offline model package installer (`cloudrobo model install`)."""

from __future__ import annotations

import json
import logging
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from ..common.config import EdgeConfig
from ..common.errors import (
    E_INSTALL_IO,
    E_INSTALL_PERM,
    E_PROXY_UNAVAILABLE,
    ModelEdgeError,
)
from ..common.package import (
    WB_BIN_REL,
    load_manifest,
    load_wrap,
    verify_abi,
    verify_checksums_v2,
    verify_runtime_and_table,
    verify_units_and_mirror,
)
from ..proxy.state import read_proc_starttime
from .proxy_client import PilotProxyClient

logger = logging.getLogger(__name__)


@dataclass
class InstallResult:
    asset_id: str
    version_id: str
    install_dir: Path
    idempotent: bool
    proxy_visible: bool
    proxy_warning: Optional[str] = None


def _apply_install_permissions(target_dir: Path, models_root: Path) -> None:
    """Enforce §3 permission rules: models/ 0700, security/* 0600, runtime .so 0700, protected/ 0700."""
    try:
        os.chmod(models_root, 0o700)
        os.chmod(target_dir.parent, 0o700)
        os.chmod(target_dir, 0o700)

        for root, dirs, files in os.walk(target_dir):
            root_path = Path(root)
            rel_root = root_path.relative_to(target_dir).as_posix()

            for dname in dirs:
                dpath = root_path / dname
                os.chmod(dpath, 0o700)

            for fname in files:
                fpath = root_path / fname
                rel_file = fpath.relative_to(target_dir).as_posix()
                if rel_file.startswith("security/"):
                    os.chmod(fpath, 0o600)
                elif rel_file == "lib/liblicense_runtime.so":
                    os.chmod(fpath, 0o700)
                elif rel_file == WB_BIN_REL:
                    os.chmod(fpath, 0o600)
                elif rel_file.startswith("protected/"):
                    os.chmod(fpath, 0o600)
                elif rel_file.startswith("scripts/") and fname.endswith(".sh"):
                    os.chmod(fpath, 0o755)
                elif rel_root == "." and fname in ("manifest.json", "CHECKSUMS.json"):
                    os.chmod(fpath, 0o644)
                elif rel_file.startswith(("include/", "resources/")):
                    os.chmod(fpath, 0o644)
                else:
                    os.chmod(fpath, 0o644)
    except OSError as e:
        raise ModelEdgeError(E_INSTALL_PERM, "Failed to apply install permissions: {0}".format(e))


def _validate_package_dir(
    package_dir: Path,
    target_python_abi: Optional[str],
    runtime_wb_ver_fn: Optional[Callable[[Path], str]],
):
    # Step 1 & 4: manifest.json schema + host/python ABI
    manifest = load_manifest(package_dir)
    verify_abi(manifest, target_python_abi=target_python_abi)
    # Step 2: CHECKSUMS.json v2
    verify_checksums_v2(package_dir)
    # Step 2b & 2c: units[] DAG closure + protected/ exact mirror + no plaintext algo .so
    verify_units_and_mirror(package_dir, manifest)
    # Step 3, 3b, 3c: wrap + 10-field TreeMap AAD + runtime .so & device_whitebox.bin
    wrap = load_wrap(package_dir, manifest=manifest)
    verify_runtime_and_table(package_dir, wrap, runtime_wb_ver_fn=runtime_wb_ver_fn)
    return manifest, wrap


def install_package(
    package_dir: Path,
    config: EdgeConfig,
    proxy_client: Optional[PilotProxyClient] = None,
    runtime_wb_ver_fn: Optional[Callable[[Path], str]] = None,
    target_python_abi: Optional[str] = None,
    require_proxy: bool = False,
) -> InstallResult:
    """Validate and atomically install an offline model package into pilot_proxy_home."""
    src_dir = Path(package_dir).resolve()
    if not src_dir.is_dir():
        raise ModelEdgeError(E_INSTALL_IO, "Package directory does not exist: {0}".format(src_dir))

    manifest, _ = _validate_package_dir(src_dir, target_python_abi, runtime_wb_ver_fn)

    models_root = config.models_dir
    asset_dir = models_root / manifest.asset_id
    target_dir = asset_dir / manifest.version_id

    # Step 5: Idempotent success if already installed with same version and valid
    if target_dir.is_dir():
        try:
            _validate_package_dir(target_dir, target_python_abi, runtime_wb_ver_fn)
            _apply_install_permissions(target_dir, models_root)
            proxy_visible, warning = _notify_proxy(
                manifest.asset_id, config, proxy_client, require_proxy
            )
            return InstallResult(
                asset_id=manifest.asset_id,
                version_id=manifest.version_id,
                install_dir=target_dir,
                idempotent=True,
                proxy_visible=proxy_visible,
                proxy_warning=warning,
            )
        except ModelEdgeError:
            # Existing directory is corrupted; re-install cleanly below
            pass

    # Step 6 & 7: Atomic copy via staging directory + lock + permissions
    try:
        asset_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise ModelEdgeError(E_INSTALL_IO, "Failed to create models directory: {0}".format(e))

    lock_file = asset_dir / ".install.lock"
    staging_dir = asset_dir / ".tmp-{0}-{1}".format(manifest.version_id, os.getpid())
    backup_dir = asset_dir / ".bak-{0}-{1}".format(manifest.version_id, os.getpid())

    try:
        lock_payload = {
            "pid": os.getpid(),
            "starttime": read_proc_starttime(os.getpid()),
        }
        lock_file.write_text(json.dumps(lock_payload), encoding="utf-8")
        if staging_dir.exists():
            shutil.rmtree(staging_dir)
        shutil.copytree(src_dir, staging_dir, symlinks=False)
        _apply_install_permissions(staging_dir, models_root)

        if target_dir.exists():
            if backup_dir.exists():
                shutil.rmtree(backup_dir)
            os.replace(target_dir, backup_dir)
        os.replace(staging_dir, target_dir)
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
        _apply_install_permissions(target_dir, models_root)
    except ModelEdgeError:
        shutil.rmtree(staging_dir, ignore_errors=True)
        if not target_dir.exists() and backup_dir.exists():
            os.replace(backup_dir, target_dir)
        raise
    except OSError as e:
        shutil.rmtree(staging_dir, ignore_errors=True)
        if not target_dir.exists() and backup_dir.exists():
            try:
                os.replace(backup_dir, target_dir)
            except OSError:
                pass
        raise ModelEdgeError(E_INSTALL_IO, "Failed to install package: {0}".format(e))
    finally:
        try:
            lock_file.unlink()
        except OSError:
            pass

    # Step 8: Confirm visible in pilot-proxy (non-blocking by default for offline provisioning)
    proxy_visible, warning = _notify_proxy(manifest.asset_id, config, proxy_client, require_proxy)
    return InstallResult(
        asset_id=manifest.asset_id,
        version_id=manifest.version_id,
        install_dir=target_dir,
        idempotent=False,
        proxy_visible=proxy_visible,
        proxy_warning=warning,
    )


def _notify_proxy(
    asset_id: str,
    config: EdgeConfig,
    proxy_client: Optional[PilotProxyClient],
    require_proxy: bool,
) -> tuple:
    client = proxy_client or PilotProxyClient(
        socket_path=config.socket_path,
        listen_addr=config.listen_addr,
    )
    try:
        resp = client.list_models()
        models = resp.get("models", [])
        visible = any(m.get("asset_id") == asset_id for m in models if isinstance(m, dict))
        return visible, None
    except ModelEdgeError as e:
        if e.code == E_PROXY_UNAVAILABLE and not require_proxy:
            msg = "pilot-proxy is not running; package installed offline and will be visible once pilot-proxy starts"
            logger.warning(msg)
            return False, msg
        raise
