"""Tests for cloud ModelPackageDownloader (3-URL + checksums) and Click CLI commands."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from cloudrobo_model.cloud.cli import model_package
from cloudrobo_model.cloud.downloader import ModelPackageDownloader
from cloudrobo_model.common.errors import E_CHECKSUM, E_PERMISSION_DENIED, ModelEdgeError
from cloudrobo_model.common.package import load_wrap, verify_checksums_v2, verify_runtime_and_table
from cloudrobo_model.edge.cli import model
from conftest import (
    TEST_ASSET_ID,
    TEST_DEVICE_ID,
    TEST_ENCRYPTED_AT,
    TEST_EXPIRES_AT,
    TEST_ISSUED_AT,
    TEST_ROBOT_ID,
    TEST_ROBOT_SN,
    TEST_TENANT_ID,
    TEST_USER_ID,
    TEST_VERSION_ID,
    build_sample_package,
    make_kdf_gcm_fields,
)


def _make_tar_gz_bytes(src_dir: Path) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path in sorted(src_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(src_dir).as_posix()
                if rel in (
                    "CHECKSUMS.json",
                    "security/model_key_wrap.json",
                    "lib/liblicense_runtime.so",
                    "lib/device_whitebox.bin",
                ):
                    continue
                tf.add(path, arcname=rel)
    return buf.getvalue()


def _make_zip_bytes(src_dir: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(src_dir).as_posix()
                if rel in (
                    "CHECKSUMS.json",
                    "security/model_key_wrap.json",
                    "lib/liblicense_runtime.so",
                    "lib/device_whitebox.bin",
                ):
                    continue
                zf.write(path, arcname=rel)
    return buf.getvalue()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _FakePresignedResponse:
    def __init__(self, content: bytes, status_code: int = 200) -> None:
        self._content = content
        self.status_code = status_code

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_content(self, chunk_size: int = 1024):
        yield self._content


def test_downloader_3_urls_resume_checksums_and_sanitized_wrap(tmp_path: Path):
    src_pkg = build_sample_package(tmp_path / "src")
    archive_bytes = _make_tar_gz_bytes(src_pkg)
    so_bytes = (src_pkg / "lib" / "liblicense_runtime.so").read_bytes()
    bin_bytes = (src_pkg / "lib" / "device_whitebox.bin").read_bytes()

    asset_url = "https://obs.example.com/model/car-pose-ik/0.1.3/pkg.tar.gz?Sig=1"
    so_url = "https://obs.example.com/lib/liblicense_runtime.so?Sig=2"
    wbbin_url = "https://obs.example.com/lib/device_whitebox.bin?Sig=3"

    mock_http = MagicMock()
    mock_http.config = MagicMock()
    mock_http.config.get_endpoint.return_value = "http://pilot-manager.internal:8080"
    mock_http.config.verify_ssl = False
    mock_http.config.ca_bundle = ""
    mock_http.post.return_value = {
        "asset_download_url": asset_url,
        "so_download_url": so_url,
        "wbbin_download_url": wbbin_url,
        "url_expires_at": TEST_EXPIRES_AT,
        "checksum": {
            "bin": "sha256:" + _sha256_bytes(bin_bytes),
        },
        "wb_ver": "hiwb/1.0.0+wb/1",
        "kdf": make_kdf_gcm_fields(),
        "expires_at": TEST_EXPIRES_AT,
        "encrypted_at": TEST_ENCRYPTED_AT,
        "issued_at": TEST_ISSUED_AT,
        "user_id": TEST_USER_ID,
        "tenant_id": TEST_TENANT_ID,
    }

    # Pre-seed partial asset archive to verify HTTP Range resume (206)
    out_dir = tmp_path / "downloaded"
    part_path = tmp_path / ".downloaded.download" / "package.tar.gz.part"
    part_path.parent.mkdir(parents=True, exist_ok=True)
    split_at = 20
    part_path.write_bytes(archive_bytes[:split_at])

    seen_headers = {}

    def fake_get(url, headers=None, stream=True, timeout=60.0, verify=True):
        assert "Authorization" not in (headers or {})
        if url == asset_url:
            seen_headers.update(headers or {})
            return _FakePresignedResponse(archive_bytes[split_at:], status_code=206)
        if url == so_url:
            return _FakePresignedResponse(so_bytes, status_code=200)
        if url == wbbin_url:
            return _FakePresignedResponse(bin_bytes, status_code=200)
        raise AssertionError("Unexpected URL: " + url)

    fake_sess = MagicMock()
    fake_sess.get.side_effect = fake_get

    downloader = ModelPackageDownloader(http_client=mock_http, presigned_session=fake_sess)
    res = downloader.download(
        robot_id=TEST_ROBOT_ID,
        asset_id=TEST_ASSET_ID,
        version_id=TEST_VERSION_ID,
        device_id=TEST_DEVICE_ID,
        robot_sn=TEST_ROBOT_SN,
        output_dir=out_dir,
        idempotency_key="fixed-idem-key",
    )

    # Verify Idempotency-Key sent to pilot-manager
    mock_http.post.assert_called_once()
    call_kwargs = mock_http.post.call_args[1]
    assert call_kwargs["headers"]["Idempotency-Key"] == "fixed-idem-key"

    # Verify Range resume worked
    assert seen_headers.get("Range") == "bytes={0}-".format(split_at)
    assert res.checksum_file.is_file()
    verify_checksums_v2(out_dir)

    # Verify transient presigned URLs stripped and AAD context fields persisted
    wrap_raw = json.loads((out_dir / "security" / "model_key_wrap.json").read_text(encoding="utf-8"))
    for transient in ("asset_download_url", "so_download_url", "wbbin_download_url", "url_expires_at"):
        assert transient not in wrap_raw
    assert wrap_raw["robot_id"] == TEST_ROBOT_ID
    assert wrap_raw["device_id"] == TEST_DEVICE_ID

    # Downloaded package passes full wrap + runtime .so + standalone .bin verification
    wrap = load_wrap(out_dir)
    verify_runtime_and_table(out_dir, wrap, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")


def test_downloader_rejects_bad_bin_checksum_without_touching_output(tmp_path: Path):
    src_pkg = build_sample_package(tmp_path / "src")
    archive_bytes = _make_tar_gz_bytes(src_pkg)
    so_bytes = (src_pkg / "lib" / "liblicense_runtime.so").read_bytes()

    asset_url = "https://obs.example.com/pkg.tar.gz"
    so_url = "https://obs.example.com/liblicense_runtime.so"
    wbbin_url = "https://obs.example.com/device_whitebox.bin"

    mock_http = MagicMock()
    mock_http.config = MagicMock()
    mock_http.config.get_endpoint.return_value = "https://pilot-manager.example.com"
    mock_http.config.verify_ssl = True
    mock_http.config.ca_bundle = ""
    mock_http.post.return_value = {
        "asset_download_url": asset_url,
        "so_download_url": so_url,
        "wbbin_download_url": wbbin_url,
        "checksum": {
            "bin": "sha256:" + ("f" * 64),  # mismatch
        },
        "wb_ver": "hiwb/1.0.0+wb/1",
        "kdf": make_kdf_gcm_fields(),
        "expires_at": TEST_EXPIRES_AT,
        "encrypted_at": TEST_ENCRYPTED_AT,
        "issued_at": TEST_ISSUED_AT,
        "user_id": TEST_USER_ID,
        "tenant_id": TEST_TENANT_ID,
    }

    def fake_get(url, headers=None, stream=True, timeout=60.0, verify=True):
        if url == asset_url:
            return _FakePresignedResponse(archive_bytes)
        if url == so_url:
            return _FakePresignedResponse(so_bytes)
        return _FakePresignedResponse(b"corrupted-wb-bin")

    fake_sess = MagicMock()
    fake_sess.get.side_effect = fake_get

    out_dir = tmp_path / "should_not_exist"
    downloader = ModelPackageDownloader(http_client=mock_http, presigned_session=fake_sess)
    with pytest.raises(ModelEdgeError) as exc:
        downloader.download(
            robot_id=TEST_ROBOT_ID,
            asset_id=TEST_ASSET_ID,
            version_id=TEST_VERSION_ID,
            device_id=TEST_DEVICE_ID,
            robot_sn=TEST_ROBOT_SN,
            output_dir=out_dir,
        )
    assert exc.value.code == E_CHECKSUM
    assert not out_dir.exists()


def test_downloader_maps_403_to_permission_denied(tmp_path: Path):
    mock_http = MagicMock()
    mock_http.config = MagicMock()
    mock_http.config.get_endpoint.return_value = "https://pilot-manager.example.com"
    err = RuntimeError("Request failed (403): PERMISSION_DENIED")
    mock_http.post.side_effect = err

    downloader = ModelPackageDownloader(http_client=mock_http)
    with pytest.raises(ModelEdgeError) as exc:
        downloader.download(
            robot_id=TEST_ROBOT_ID,
            asset_id=TEST_ASSET_ID,
            version_id=TEST_VERSION_ID,
            device_id=TEST_DEVICE_ID,
            robot_sn=TEST_ROBOT_SN,
            output_dir=tmp_path / "out",
        )
    assert exc.value.code == E_PERMISSION_DENIED
    assert "cloudrobo:offlineModelDeploy:download" in exc.value.message


def test_cli_edge_install_and_set_sn(tmp_path: Path):
    runner = CliRunner()
    pkg = build_sample_package(tmp_path / "usb")
    cfg_file = tmp_path / "edge.yaml"
    home_dir = tmp_path / "home"

    r_sn = runner.invoke(model, ["set-sn", TEST_ROBOT_SN, "--config", str(cfg_file)])
    assert r_sn.exit_code == 0, r_sn.output
    assert TEST_ROBOT_SN in cfg_file.read_text(encoding="utf-8")

    r_inst = runner.invoke(
        model,
        [
            "install",
            "--package-dir",
            str(pkg),
            "--home",
            str(home_dir),
            "--socket",
            str(tmp_path / "missing.sock"),
            "--skip-runtime-ver",
            "--json-output",
        ],
    )
    assert r_inst.exit_code == 0, r_inst.output
    data = json.loads(r_inst.output)
    assert data["asset_id"] == TEST_ASSET_ID
    assert data["version_id"] == TEST_VERSION_ID
    assert data["idempotent"] is False


def test_cli_model_package_requires_device_id(tmp_path: Path):
    runner = CliRunner()
    r = runner.invoke(
        model_package,
        [
            "download",
            "--robot-id",
            TEST_ROBOT_ID,
            "--asset-id",
            TEST_ASSET_ID,
            "--version-id",
            TEST_VERSION_ID,
            "--robot-sn",
            TEST_ROBOT_SN,
            "--output-dir",
            str(tmp_path / "out"),
        ],
    )
    assert r.exit_code != 0
    assert "device-id" in r.output.lower() or "设备指纹" in r.output


def test_downloader_rolls_back_and_cleans_staging_on_corrupt_archive(tmp_path: Path):
    corrupt_bytes = b"not-a-valid-tar-archive"
    so_bytes = b"so"
    bin_bytes = b"bin"

    asset_url = "https://obs.example.com/corrupt.tar.gz?Sig=1"
    so_url = "https://obs.example.com/liblicense_runtime.so?Sig=2"
    wbbin_url = "https://obs.example.com/device_whitebox.bin?Sig=3"

    mock_http = MagicMock()
    mock_http.config = MagicMock()
    mock_http.config.get_endpoint.return_value = "https://pilot-manager.example.com"
    mock_http.config.verify_ssl = True
    mock_http.config.ca_bundle = ""
    mock_http.post.return_value = {
        "asset_download_url": asset_url,
        "so_download_url": so_url,
        "wbbin_download_url": wbbin_url,
        "checksum": {
            "bin": "sha256:" + _sha256_bytes(bin_bytes),
        },
        "wb_ver": "hiwb/1.0.0+wb/1",
        "kdf": make_kdf_gcm_fields(),
        "expires_at": TEST_EXPIRES_AT,
        "encrypted_at": TEST_ENCRYPTED_AT,
        "issued_at": TEST_ISSUED_AT,
        "user_id": TEST_USER_ID,
        "tenant_id": TEST_TENANT_ID,
    }

    def fake_get(url, headers=None, stream=True, timeout=60.0, verify=True):
        if url == asset_url:
            return _FakePresignedResponse(corrupt_bytes)
        if url == so_url:
            return _FakePresignedResponse(so_bytes)
        return _FakePresignedResponse(bin_bytes)

    fake_sess = MagicMock()
    fake_sess.get.side_effect = fake_get

    out_dir = tmp_path / "existing_pkg"
    out_dir.mkdir(parents=True)
    sentinel = out_dir / "sentinel.txt"
    sentinel.write_text("keep-me", encoding="utf-8")

    downloader = ModelPackageDownloader(http_client=mock_http, presigned_session=fake_sess)
    with pytest.raises(ModelEdgeError):
        downloader.download(
            robot_id=TEST_ROBOT_ID,
            asset_id=TEST_ASSET_ID,
            version_id=TEST_VERSION_ID,
            device_id=TEST_DEVICE_ID,
            robot_sn=TEST_ROBOT_SN,
            output_dir=out_dir,
        )

    assert sentinel.read_text(encoding="utf-8") == "keep-me"
    leftovers = [p.name for p in tmp_path.iterdir() if ".staging." in p.name or ".bak." in p.name]
    assert leftovers == []


def test_downloader_adapts_current_server_response_format(tmp_path: Path):
    """Verify real server response shape: extensionless zip URL, empty asset/so checksum, 36B ct + salt/iterations."""
    src_pkg = build_sample_package(tmp_path / "src", wb_ver="26.1.0")
    archive_bytes = _make_zip_bytes(src_pkg)
    so_bytes = (src_pkg / "lib" / "liblicense_runtime.so").read_bytes()
    bin_bytes = (src_pkg / "lib" / "device_whitebox.bin").read_bytes()

    asset_url = "https://cloudrobo-bucket.obs.example.com:443/asset/tenant/ws/asset-id/version-id?AccessKeyId=AK&Signature=SIG"
    so_url = "https://cloudrobo-whitebox.obs.example.com:443/liblicense_runtime.so?AccessKeyId=AK&Signature=SIG"
    wbbin_url = "https://cloudrobo-whitebox.obs.example.com:443/table/tenant/dev/id/whitebox_table.bin?AccessKeyId=AK&Signature=SIG"

    mock_http = MagicMock()
    mock_http.config = MagicMock()
    mock_http.config.get_endpoint.return_value = "https://pilot-manager.example.com"
    mock_http.config.verify_ssl = False
    mock_http.config.ca_bundle = ""
    mock_http.post.return_value = {
        "asset_download_url": asset_url,
        "so_download_url": so_url,
        "wbbin_download_url": wbbin_url,
        "checksum": {
            "asset": "sha256:",
            "so": "sha256:",
            "bin": "sha256:" + _sha256_bytes(bin_bytes),
        },
        "wb_ver": "26.1.0",
        "kdf": make_kdf_gcm_fields(ct_len=36, include_salt_iterations=True),
        "expires_at": "2027-12-18 03:40:06",
        "encrypted_at": "2026-12-18 03:40:16",
        "issued_at": "2026-12-18 03:40:06",
        "user_id": TEST_USER_ID,
        "tenant_id": TEST_TENANT_ID,
    }

    def fake_get(url, headers=None, stream=True, timeout=60.0, verify=True):
        if url == asset_url:
            return _FakePresignedResponse(archive_bytes)
        if url == so_url:
            return _FakePresignedResponse(so_bytes)
        if url == wbbin_url:
            return _FakePresignedResponse(bin_bytes)
        raise AssertionError("Unexpected URL: " + url)

    fake_sess = MagicMock()
    fake_sess.get.side_effect = fake_get

    out_dir = tmp_path / "downloaded_real_format"
    downloader = ModelPackageDownloader(http_client=mock_http, presigned_session=fake_sess)
    res = downloader.download(
        robot_id=TEST_ROBOT_ID,
        asset_id=TEST_ASSET_ID,
        version_id=TEST_VERSION_ID,
        device_id=TEST_DEVICE_ID,
        robot_sn=TEST_ROBOT_SN,
        output_dir=out_dir,
    )

    assert res.checksum_file.is_file()
    verify_checksums_v2(out_dir)

    wrap = load_wrap(out_dir)
    assert wrap.wb_ver == "26.1.0"
    assert len(wrap.wrap_blob) == 5 + 12 + 16 + 36
    assert wrap.kdf_salt is not None and len(wrap.kdf_salt) == 16
    assert wrap.kdf_iterations == 10000
    verify_runtime_and_table(out_dir, wrap, runtime_wb_ver_fn=lambda _: "26.1.0")
