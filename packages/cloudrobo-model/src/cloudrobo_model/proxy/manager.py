"""Model lifecycle manager: fused verification, mutex, state machine, and memfd launch."""

from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..common.config import EdgeConfig
from ..common.errors import (
    E_ALGO_LOAD,
    E_BUSY,
    E_DEVICE_MISMATCH,
    E_EXPIRED,
    E_MODEL_NOT_FOUND,
    E_SN_MISMATCH,
    ModelEdgeError,
)
from ..common.package import (
    ManifestInfo,
    UnitSpec,
    WrapInfo,
    load_manifest,
    load_wrap,
    parse_iso8601_utc,
    verify_abi,
    verify_required_enc_files,
    verify_runtime_and_table,
    verify_units_and_mirror,
)
from .device import collect_device_id, get_robot_sn
from .runtime import LicenseRuntimeAdapter
from .state import ProcessRecord, StateStore, is_process_alive, read_proc_starttime

logger = logging.getLogger(__name__)

_BOOTSTRAP_DIR = Path(__file__).resolve().parent / "bootstrap"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def _version_sort_key(version_str: str) -> Tuple[Any, ...]:
    parts: List[Any] = []
    for token in version_str.replace("-", ".").split("."):
        if token.isdigit():
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return tuple(parts)


class ModelManager:
    """Orchestrates model start/stop/status with strict two-stage fused verification."""

    def __init__(
        self,
        config: EdgeConfig,
        runtime: Optional[LicenseRuntimeAdapter] = None,
        device_id_fn: Optional[Callable[[], str]] = None,
        robot_sn_fn: Optional[Callable[[], str]] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        target_python_abi: Optional[str] = None,
    ) -> None:
        self.config = config
        self.runtime = runtime or LicenseRuntimeAdapter()
        self._device_id_fn = device_id_fn or (lambda: collect_device_id(self.config.deviceid_helper_path))
        self._robot_sn_fn = robot_sn_fn or (lambda: get_robot_sn(self.config))
        self._now_fn = now_fn or _utc_now
        self._target_python_abi = target_python_abi

        self._store = StateStore(self.config.state_file)
        self._global_lock = threading.Lock()
        self._asset_locks: Dict[str, threading.Lock] = {}
        self._records: Dict[str, ProcessRecord] = self._recover_state()

    def _get_asset_lock(self, asset_id: str) -> threading.Lock:
        with self._global_lock:
            lock = self._asset_locks.get(asset_id)
            if lock is None:
                lock = threading.Lock()
                self._asset_locks[asset_id] = lock
            return lock

    def _recover_state(self) -> Dict[str, ProcessRecord]:
        records = self._store.load()
        changed = False
        for asset_id, rec in records.items():
            if rec.state in ("RUNNING", "STARTING", "EXPIRED"):
                if is_process_alive(rec.pid, rec.starttime):
                    rec.state = "RUNNING"
                else:
                    rec.state = "FAILED"
                    rec.pid = None
                    rec.starttime = None
                    rec.running_version = None
                    changed = True
            elif rec.state == "STOPPING":
                if not is_process_alive(rec.pid, rec.starttime):
                    rec.state = "STOPPED"
                    rec.pid = None
                    rec.starttime = None
                    rec.running_version = None
                    changed = True
        if changed:
            self._store.save(records)
        return records

    def _persist(self) -> None:
        self._store.save(self._records)

    def _is_install_in_progress(self, asset_id: str) -> bool:
        asset_dir = self.config.models_dir / asset_id
        lock_file = asset_dir / ".install.lock"
        if not lock_file.exists():
            return False

        pid: Optional[int] = None
        starttime: Optional[int] = None
        try:
            raw = lock_file.read_text(encoding="utf-8").strip()
            if raw.startswith("{"):
                data = json.loads(raw)
                if isinstance(data, dict):
                    pid = int(data["pid"]) if data.get("pid") is not None else None
                    starttime = int(data["starttime"]) if data.get("starttime") is not None else None
            elif raw.isdigit():
                pid = int(raw)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pid = None

        if pid is not None and is_process_alive(pid, starttime):
            return True

        # Stale lock left behind by crash or power loss: clean up lock and orphaned tmp dirs for that pid
        logger.warning("Cleaning stale install lock for %s (pid=%s)", asset_id, pid)
        try:
            lock_file.unlink()
        except OSError:
            pass
        if pid is not None and asset_dir.is_dir():
            suffix = "-{0}".format(pid)
            for entry in asset_dir.iterdir():
                if entry.is_dir() and entry.name.startswith(".tmp-") and entry.name.endswith(suffix):
                    shutil.rmtree(entry, ignore_errors=True)
        return False

    def _discover_installed(self, asset_id: str, version_id: Optional[str] = None) -> Tuple[str, Path]:
        asset_dir = self.config.models_dir / asset_id
        if not asset_dir.is_dir():
            raise ModelEdgeError(E_MODEL_NOT_FOUND, "Model {0} is not installed".format(asset_id))
        if version_id:
            ver_dir = asset_dir / version_id
            if not ver_dir.is_dir():
                raise ModelEdgeError(
                    E_MODEL_NOT_FOUND,
                    "Model {0} version {1} is not installed".format(asset_id, version_id),
                )
            return version_id, ver_dir

        candidates = [
            p.name
            for p in asset_dir.iterdir()
            if p.is_dir() and not p.name.startswith(".")
        ]
        if not candidates:
            raise ModelEdgeError(E_MODEL_NOT_FOUND, "No installed versions found for {0}".format(asset_id))
        candidates.sort(key=_version_sort_key)
        latest = candidates[-1]
        return latest, asset_dir / latest

    def _read_expires_at(self, version_dir: Path) -> Optional[str]:
        try:
            wrap = load_wrap(version_dir)
            return wrap.aad.expires_at
        except ModelEdgeError:
            return None

    def _read_deployment_mode(self, version_dir: Path) -> str:
        try:
            manifest = load_manifest(version_dir)
            return manifest.deployment_mode
        except ModelEdgeError:
            return "BARE_PROCESS"

    def _refresh_record_liveness(self, rec: ProcessRecord) -> None:
        if rec.state in ("RUNNING", "EXPIRED") and not is_process_alive(rec.pid, rec.starttime):
            rec.state = "FAILED"
            rec.pid = None
            rec.starttime = None
            rec.running_version = None
            self._persist()

    def _build_model_status(self, asset_id: str, installed_version: str, version_dir: Path) -> Dict[str, Any]:
        rec = self._records.get(asset_id)
        if rec is not None:
            self._refresh_record_liveness(rec)
        expires_at = self._read_expires_at(version_dir)
        deployment_mode = (
            rec.deployment_mode if rec is not None else self._read_deployment_mode(version_dir)
        )

        state = rec.state if rec is not None else "STOPPED"
        if state == "RUNNING" and expires_at:
            try:
                if self._now_fn() >= parse_iso8601_utc(expires_at):
                    # D9 Plan A: do not auto-kill running instance, mark status as EXPIRED
                    state = "EXPIRED"
            except ValueError:
                pass

        return {
            "asset_id": asset_id,
            "installed_version": installed_version,
            "running_version": rec.running_version if rec and state in ("RUNNING", "EXPIRED") else None,
            "state": state,
            "pid": rec.pid if rec and state in ("RUNNING", "EXPIRED") else None,
            "started_at": rec.started_at if rec and state in ("RUNNING", "EXPIRED") else None,
            "expires_at": expires_at,
            "deployment_mode": deployment_mode,
        }

    def list_models(self) -> Dict[str, Any]:
        models: List[Dict[str, Any]] = []
        if self.config.models_dir.is_dir():
            for entry in sorted(self.config.models_dir.iterdir(), key=lambda p: p.name):
                if not entry.is_dir() or entry.name.startswith("."):
                    continue
                try:
                    ver, ver_dir = self._discover_installed(entry.name)
                except ModelEdgeError:
                    continue
                models.append(self._build_model_status(entry.name, ver, ver_dir))
        return {"models": models}

    def get_model(self, asset_id: str) -> Dict[str, Any]:
        ver, ver_dir = self._discover_installed(asset_id)
        return self._build_model_status(asset_id, ver, ver_dir)

    def start_model(self, asset_id: str, version_id: Optional[str] = None) -> Dict[str, Any]:
        lock = self._get_asset_lock(asset_id)
        if not lock.acquire(blocking=False):
            raise ModelEdgeError(E_BUSY, "Another start/stop operation is in progress for {0}".format(asset_id))
        try:
            if self._is_install_in_progress(asset_id):
                raise ModelEdgeError(E_BUSY, "Installation is in progress for {0}".format(asset_id))

            installed_version, ver_dir = self._discover_installed(asset_id, version_id=version_id)

            # Idempotent start if same version is already RUNNING; conflict if switching versions
            existing = self._records.get(asset_id)
            if existing is not None:
                self._refresh_record_liveness(existing)
                if existing.state in ("RUNNING", "EXPIRED") and is_process_alive(existing.pid, existing.starttime):
                    if version_id is not None and existing.running_version != installed_version:
                        raise ModelEdgeError(
                            E_BUSY,
                            "Model {0} is already running version {1}; stop it before starting {2}".format(
                                asset_id, existing.running_version, installed_version
                            ),
                        )
                    return {
                        "state": "RUNNING",
                        "pid": existing.pid,
                        "running_version": existing.running_version,
                    }

            # --- Stage 1: Plaintext diagnosable checks (strict order ① -> ⑥) ---
            # ① Directory & manifest / wrap / units / enc completeness
            manifest = load_manifest(ver_dir)
            verify_abi(manifest, target_python_abi=self._target_python_abi)
            ordered_units = verify_units_and_mirror(ver_dir, manifest)
            protected_ordered = [u for u in ordered_units if u.level == "protected"]
            verify_required_enc_files(ver_dir, manifest)

            # ② Wrap structure & 10-field TreeMap AAD validation
            wrap = load_wrap(ver_dir, manifest=manifest)

            # ③ & ③b Runtime .so & standalone device_whitebox.bin sha256 + wb_ver major version check
            so_path, bin_path = verify_runtime_and_table(
                ver_dir, wrap, runtime_wb_ver_fn=self.runtime.get_wb_ver
            )

            # ④ Expiry check (D9 Plan A: reject new start when expired)
            expires_dt = parse_iso8601_utc(wrap.aad.expires_at)
            if self._now_fn() >= expires_dt:
                raise ModelEdgeError(
                    E_EXPIRED,
                    "Model authorization expired at {0}".format(wrap.aad.expires_at),
                )

            # ⑤ DeviceID check via privileged deviceid-helper
            host_device_id = self._device_id_fn()
            if host_device_id != wrap.aad.device_id:
                raise ModelEdgeError(
                    E_DEVICE_MISMATCH,
                    "DeviceID mismatch: host does not match authorized device",
                )

            # ⑥ Robot SN check
            host_sn = self._robot_sn_fn()
            if host_sn != wrap.aad.robot_sn:
                raise ModelEdgeError(
                    E_SN_MISMATCH,
                    "robot_sn mismatch: host={0!r}, authorized={1!r}".format(host_sn, wrap.aad.robot_sn),
                )

            # Mark STARTING
            self._records[asset_id] = ProcessRecord(
                asset_id=asset_id,
                running_version=installed_version,
                state="STARTING",
                pid=None,
                starttime=None,
                started_at=None,
                deployment_mode=manifest.deployment_mode,
            )
            self._persist()

            # --- Stage 2: Cryptographic unseal & memfd load (⑦ -> ⑨) ---
            enc_paths = [ver_dir / u.enc_rel_path for u in protected_ordered]
            fds: List[int] = []
            proc: Optional[subprocess.Popen] = None
            try:
                if enc_paths:
                    fds = self.runtime.unseal_and_load(
                        so_path=so_path,
                        bin_path=bin_path,
                        aad_bytes=wrap.aad.raw_bytes,
                        wrap_blob=wrap.wrap_blob,
                        device_id_hex=host_device_id,
                        enc_paths=enc_paths,
                    )

                # ⑩ Launch algorithm process with inherited memfds + bootstrap PYTHONPATH
                proc = self._launch_process(ver_dir, manifest, protected_ordered, fds)
            except Exception as e:
                if proc is not None and proc.poll() is None:
                    self._terminate_pid(proc.pid)
                self._records[asset_id] = ProcessRecord(
                    asset_id=asset_id,
                    running_version=None,
                    state="FAILED",
                    pid=None,
                    starttime=None,
                    started_at=None,
                    deployment_mode=manifest.deployment_mode,
                    last_error=str(e),
                )
                self._persist()
                if isinstance(e, ModelEdgeError):
                    raise
                raise ModelEdgeError(E_ALGO_LOAD, "Failed to launch algorithm process: {0}".format(e))
            finally:
                # Parent closes its copies of memfds after child inherits them (or on failure)
                for fd in fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

            starttime = read_proc_starttime(proc.pid)
            started_at = _utc_now_iso()
            self._records[asset_id] = ProcessRecord(
                asset_id=asset_id,
                running_version=installed_version,
                state="RUNNING",
                pid=proc.pid,
                starttime=starttime,
                started_at=started_at,
                deployment_mode=manifest.deployment_mode,
            )
            self._persist()

            return {
                "state": "RUNNING",
                "pid": proc.pid,
                "running_version": installed_version,
                "started_at": started_at,
            }
        finally:
            lock.release()

    def _launch_process(
        self,
        ver_dir: Path,
        manifest: ManifestInfo,
        protected_units: List[UnitSpec],
        fds: List[int],
    ) -> subprocess.Popen:
        start_script = ver_dir / "scripts" / "start.sh"
        if not start_script.is_file():
            raise ModelEdgeError(E_ALGO_LOAD, "Missing scripts/start.sh in {0}".format(ver_dir))

        pyext_map: Dict[str, int] = {}
        unit_fds: List[Dict[str, Any]] = []
        for unit, fd in zip(protected_units, fds):
            if unit.load == "pyext" and unit.module:
                pyext_map[unit.module] = fd
            unit_fds.append(
                {
                    "path": unit.path,
                    "load": unit.load,
                    "module": unit.module,
                    "fd": fd,
                }
            )

        env = os.environ.copy()
        existing_pypath = env.get("PYTHONPATH", "")
        bootstrap_str = str(_BOOTSTRAP_DIR)
        env["PYTHONPATH"] = (
            "{0}:{1}".format(bootstrap_str, existing_pypath) if existing_pypath else bootstrap_str
        )
        # V4.10: prevent .pyc / __pycache__ creation in install directory
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["CLOUDROBO_MEMFD_MAP"] = json.dumps(pyext_map, separators=(",", ":"))
        env["CLOUDROBO_UNIT_FDS"] = json.dumps(unit_fds, separators=(",", ":"))
        env["MODEL_ASSET_ID"] = manifest.asset_id
        env["MODEL_VERSION"] = manifest.version_id
        env["MODEL_HOME"] = str(ver_dir)
        env["MODEL_RESOURCE_DIR"] = str(ver_dir / "resources")

        try:
            proc = subprocess.Popen(
                ["/bin/bash", str(start_script)],
                cwd=str(ver_dir),
                env=env,
                pass_fds=tuple(fds),
                start_new_session=True,
            )
        except OSError as e:
            raise ModelEdgeError(E_ALGO_LOAD, "Failed to exec scripts/start.sh: {0}".format(e))

        # Brief check to catch immediate crash on startup
        time.sleep(0.05)
        ret = proc.poll()
        if ret is not None and ret != 0:
            raise ModelEdgeError(
                E_ALGO_LOAD,
                "scripts/start.sh exited immediately with code {0}".format(ret),
            )
        return proc

    def stop_model(self, asset_id: str) -> Dict[str, Any]:
        lock = self._get_asset_lock(asset_id)
        if not lock.acquire(blocking=False):
            raise ModelEdgeError(E_BUSY, "Another start/stop operation is in progress for {0}".format(asset_id))
        try:
            rec = self._records.get(asset_id)
            preferred_ver = rec.running_version if rec is not None else None
            try:
                ver, ver_dir = self._discover_installed(asset_id, version_id=preferred_ver)
            except ModelEdgeError:
                ver, ver_dir = self._discover_installed(asset_id)
            if rec is None or not is_process_alive(rec.pid, rec.starttime):
                self._records[asset_id] = ProcessRecord(
                    asset_id=asset_id,
                    running_version=None,
                    state="STOPPED",
                    pid=None,
                    starttime=None,
                    started_at=None,
                    deployment_mode=self._read_deployment_mode(ver_dir),
                )
                self._persist()
                return {"state": "STOPPED", "asset_id": asset_id}

            rec.state = "STOPPING"
            self._persist()

            stop_script = ver_dir / "scripts" / "stop.sh"
            if stop_script.is_file():
                try:
                    env = os.environ.copy()
                    env["MODEL_ASSET_ID"] = asset_id
                    env["MODEL_VERSION"] = rec.running_version or ver
                    env["MODEL_PID"] = str(rec.pid)
                    env["MODEL_HOME"] = str(ver_dir)
                    subprocess.run(
                        ["/bin/bash", str(stop_script)],
                        cwd=str(ver_dir),
                        env=env,
                        timeout=15,
                        check=False,
                    )
                except (OSError, subprocess.SubprocessError) as e:
                    logger.warning("stop.sh failed for %s: %s", asset_id, e)

            if rec.pid is not None and is_process_alive(rec.pid, rec.starttime):
                self._terminate_pid(rec.pid)

            rec.state = "STOPPED"
            rec.pid = None
            rec.starttime = None
            rec.running_version = None
            rec.started_at = None
            self._persist()
            return {"state": "STOPPED", "asset_id": asset_id}
        finally:
            lock.release()

    @staticmethod
    def _terminate_pid(pid: int, grace_sec: float = 3.0) -> None:
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                return
        deadline = time.monotonic() + grace_sec
        while time.monotonic() < deadline:
            if not is_process_alive(pid):
                return
            time.sleep(0.05)
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
