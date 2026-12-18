"""Cloud offline model package downloader (`cloudrobo model-package download`).

Uses existing hw-cloudrobo-core HttpClient (AK/SK APIG signing, env > config precedence,
existing SSL settings) for the single material-issue POST with Idempotency-Key, then
downloads asset archive, liblicense_runtime.so, and device_whitebox.bin via presigned
URLs without carrying AK/SK, verifies checksum.bin, and atomically commits.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tarfile
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import requests

from ..common.errors import E_CHECKSUM, E_DOWNLOAD_FAILED, E_PERMISSION_DENIED, ModelEdgeError
from ..common.package import generate_checksums_v2, sha256_file, strip_sha256_prefix

logger = logging.getLogger(__name__)

REQUIRED_IAM_ACTION = "cloudrobo:offlineModelDeploy:download"
DEFAULT_SERVICE_KEY = "cloudrobo-service"

_TRANSIENT_WRAP_FIELDS = frozenset(
    {
        "asset_download_url",
        "so_download_url",
        "wbbin_download_url",
        "url_expires_at",
    }
)


@dataclass
class DownloadResult:
    robot_id: str
    asset_id: str
    version_id: str
    output_dir: Path
    checksum_file: Path
    idempotency_key: str


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            member_path = (dest_dir / member.name).resolve()
            if not str(member_path).startswith(str(dest_resolved) + os.sep) and member_path != dest_resolved:
                raise ModelEdgeError(
                    E_DOWNLOAD_FAILED,
                    "Unsafe path detected in archive: {0}".format(member.name),
                )
        tf.extractall(dest_dir)


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            member_path = (dest_dir / info.filename).resolve()
            if not str(member_path).startswith(str(dest_resolved) + os.sep) and member_path != dest_resolved:
                raise ModelEdgeError(
                    E_DOWNLOAD_FAILED,
                    "Unsafe path detected in zip archive: {0}".format(info.filename),
                )
        zf.extractall(dest_dir)


def _safe_extract_archive(archive_path: Path, dest_dir: Path) -> None:
    if zipfile.is_zipfile(archive_path):
        _safe_extract_zip(archive_path, dest_dir)
        return
    if tarfile.is_tarfile(archive_path):
        _safe_extract_tar(archive_path, dest_dir)
        return
    raise ModelEdgeError(
        E_DOWNLOAD_FAILED,
        "Unsupported or corrupted asset archive format: {0}".format(archive_path.name),
    )


def _verify_downloaded_sha(file_path: Path, expected_raw: Optional[str], label: str) -> None:
    expected = strip_sha256_prefix(expected_raw or "")
    if not expected:
        return
    actual = sha256_file(file_path)
    if actual != expected:
        raise ModelEdgeError(
            E_CHECKSUM,
            "Downloaded {0} sha256 mismatch: expected {1}, got {2}".format(label, expected, actual),
        )


def download_presigned_file(
    url: str,
    dest_file: Path,
    timeout: float = 60.0,
    verify: Any = True,
    session: Optional[requests.Session] = None,
) -> Path:
    """Download a file from a presigned URL with HTTP Range resume (never attaches AK/SK)."""
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    part_file = dest_file.with_suffix(dest_file.suffix + ".part")
    existing_size = part_file.stat().st_size if part_file.is_file() else 0

    headers: Dict[str, str] = {}
    if existing_size > 0:
        headers["Range"] = "bytes={0}-".format(existing_size)

    sess = session or requests.Session()
    try:
        with sess.get(url, headers=headers, stream=True, timeout=timeout, verify=verify) as resp:
            if resp.status_code == 416 and existing_size > 0:
                os.replace(part_file, dest_file)
                return dest_file
            if resp.status_code not in (200, 206):
                raise ModelEdgeError(
                    E_DOWNLOAD_FAILED,
                    "Presigned download failed with HTTP {0}".format(resp.status_code),
                )
            mode = "ab" if resp.status_code == 206 and existing_size > 0 else "wb"
            with open(part_file, mode) as f:
                for chunk in resp.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        f.write(chunk)
    except requests.RequestException as e:
        raise ModelEdgeError(E_DOWNLOAD_FAILED, "Presigned download error: {0}".format(e))
    finally:
        if session is None:
            sess.close()

    os.replace(part_file, dest_file)
    return dest_file


class ModelPackageDownloader:
    """Requests device-bound offline model materials from pilot-manager and assembles the package."""

    def __init__(
        self,
        http_client: Optional[Any] = None,
        endpoint: Optional[str] = None,
        presigned_session: Optional[requests.Session] = None,
    ) -> None:
        if http_client is None:
            from cloudrobo_core.sdk import Config, HttpClient  # lazy import (D2)

            cfg = Config()
            http_client = HttpClient(cfg)
        self.http = http_client
        self._endpoint = endpoint
        self._presigned_session = presigned_session

    def _resolve_base_url(self) -> str:
        if self._endpoint:
            return self._endpoint.rstrip("/")
        cfg = getattr(self.http, "config", None)
        if cfg is not None:
            ep = cfg.get_endpoint("pilot-manager") or cfg.get_endpoint(DEFAULT_SERVICE_KEY)
            if ep:
                return ep.rstrip("/")
        raise ModelEdgeError(
            E_DOWNLOAD_FAILED,
            "pilot-manager endpoint is not configured (set CLOUDROBO_ENDPOINT_PILOT_MANAGER or --endpoint)",
        )

    def _resolve_verify(self) -> Any:
        cfg = getattr(self.http, "config", None)
        if cfg is None:
            return True
        if getattr(cfg, "ca_bundle", ""):
            return cfg.ca_bundle
        return getattr(cfg, "verify_ssl", True)

    def download(
        self,
        robot_id: str,
        asset_id: str,
        version_id: str,
        device_id: str,
        robot_sn: str,
        output_dir: Path,
        idempotency_key: Optional[str] = None,
    ) -> DownloadResult:
        idem_key = idempotency_key or str(uuid.uuid4())
        base_url = self._resolve_base_url()
        issue_url = "{0}/v1/robots/{1}/model-packages".format(base_url, robot_id)

        payload = {
            "asset_id": asset_id,
            "version_id": version_id,
            "device_id": device_id,
            "robot_sn": robot_sn,
        }
        headers = {"Idempotency-Key": idem_key}

        try:
            resp = self.http.post(issue_url, json=payload, headers=headers)
        except Exception as e:
            status_code = getattr(e, "status_code", None)
            err_text = str(e)
            if status_code == 403 or "PERMISSION_DENIED" in err_text or "(403)" in err_text:
                raise ModelEdgeError(
                    E_PERMISSION_DENIED,
                    "Permission denied (403): ensure IAM AK/SK is granted action '{0}'. Detail: {1}".format(
                        REQUIRED_IAM_ACTION, err_text
                    ),
                    http_status=403,
                )
            raise ModelEdgeError(E_DOWNLOAD_FAILED, "Failed to request model package materials: {0}".format(e))

        if not isinstance(resp, dict):
            raise ModelEdgeError(E_DOWNLOAD_FAILED, "Unexpected response from pilot-manager")

        asset_url = resp.get("asset_download_url")
        so_url = resp.get("so_download_url")
        wbbin_url = resp.get("wbbin_download_url")
        checksum_obj = resp.get("checksum") or {}

        if not asset_url or not so_url or not wbbin_url:
            raise ModelEdgeError(
                E_DOWNLOAD_FAILED,
                "Response missing required download URLs (asset_download_url, so_download_url, wbbin_download_url)",
            )

        target_dir = Path(output_dir).resolve()
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        verify = self._resolve_verify()

        # Keep resumable download cache outside target_dir so target_dir stays untouched until commit
        download_cache_dir = target_dir.parent / ".{0}.download".format(target_dir.name)
        download_cache_dir.mkdir(parents=True, exist_ok=True)

        archive_name = "package.zip" if ".zip" in str(asset_url).split("?")[0].lower() else "package.tar.gz"
        archive_path = download_cache_dir / archive_name
        download_presigned_file(
            str(asset_url),
            archive_path,
            verify=verify,
            session=self._presigned_session,
        )

        cached_runtime_so = download_cache_dir / "liblicense_runtime.so"
        download_presigned_file(
            str(so_url),
            cached_runtime_so,
            verify=verify,
            session=self._presigned_session,
        )

        cached_wb_bin = download_cache_dir / "device_whitebox.bin"
        download_presigned_file(
            str(wbbin_url),
            cached_wb_bin,
            verify=verify,
            session=self._presigned_session,
        )
        _verify_downloaded_sha(cached_wb_bin, checksum_obj.get("bin"), "device_whitebox.bin")

        # Assemble package in a hidden staging directory on the same filesystem, then atomically commit
        pid = os.getpid()
        staging_dir = target_dir.parent / ".{0}.staging.{1}".format(target_dir.name, pid)
        backup_dir = target_dir.parent / ".{0}.bak.{1}".format(target_dir.name, pid)
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        staging_dir.mkdir(parents=True, exist_ok=True)

        try:
            _safe_extract_archive(archive_path, staging_dir)

            lib_dir = staging_dir / "lib"
            lib_dir.mkdir(parents=True, exist_ok=True)

            so_dest = lib_dir / "liblicense_runtime.so"
            shutil.copy2(cached_runtime_so, so_dest)
            try:
                os.chmod(so_dest, 0o700)
            except OSError:
                pass

            bin_dest = lib_dir / "device_whitebox.bin"
            shutil.copy2(cached_wb_bin, bin_dest)
            try:
                os.chmod(bin_dest, 0o600)
            except OSError:
                pass

            # Persist sanitized model_key_wrap.json with AAD context fields (no transient presigned URLs)
            wrap_to_persist = {k: v for k, v in resp.items() if k not in _TRANSIENT_WRAP_FIELDS}
            wrap_to_persist["robot_id"] = robot_id
            wrap_to_persist["robot_sn"] = robot_sn
            wrap_to_persist["device_id"] = device_id
            wrap_to_persist["asset_id"] = asset_id
            wrap_to_persist["version_id"] = version_id

            sec_dir = staging_dir / "security"
            sec_dir.mkdir(parents=True, exist_ok=True)
            wrap_path = sec_dir / "model_key_wrap.json"
            with open(wrap_path, "w", encoding="utf-8") as f:
                json.dump(wrap_to_persist, f, indent=2, ensure_ascii=False)
                f.write("\n")
            try:
                os.chmod(wrap_path, 0o600)
            except OSError:
                pass

            # Generate CHECKSUMS.json v2 in staging before committing
            generate_checksums_v2(staging_dir)

            if target_dir.exists():
                if backup_dir.exists():
                    shutil.rmtree(backup_dir, ignore_errors=True)
                os.replace(target_dir, backup_dir)
            os.replace(staging_dir, target_dir)
            if backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)
            shutil.rmtree(download_cache_dir, ignore_errors=True)
        except Exception as e:
            shutil.rmtree(staging_dir, ignore_errors=True)
            if not target_dir.exists() and backup_dir.exists():
                try:
                    os.replace(backup_dir, target_dir)
                except OSError:
                    pass
            if isinstance(e, ModelEdgeError):
                raise
            raise ModelEdgeError(
                E_DOWNLOAD_FAILED,
                "Failed to assemble downloaded model package: {0}".format(e),
            )

        return DownloadResult(
            robot_id=robot_id,
            asset_id=asset_id,
            version_id=version_id,
            output_dir=target_dir,
            checksum_file=target_dir / "CHECKSUMS.json",
            idempotency_key=idem_key,
        )
