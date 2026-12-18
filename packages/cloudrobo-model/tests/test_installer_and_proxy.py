"""Integration tests for installer, fused verification, memfd launch, D9 expiry, and REST server."""

from __future__ import annotations

import json
import os
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List

import pytest

from cloudrobo_model.common.config import EdgeConfig
from cloudrobo_model.common.errors import (
    E_BUSY,
    E_CHECKSUM,
    E_DEVICE_MISMATCH,
    E_EXPIRED,
    E_SN_MISMATCH,
    E_TABLE_VERSION_MISMATCH,
    ModelEdgeError,
)
from cloudrobo_model.edge.installer import install_package
from cloudrobo_model.edge.proxy_client import PilotProxyClient
from cloudrobo_model.proxy.manager import ModelManager
from cloudrobo_model.proxy.server import create_server
from conftest import (
    TEST_ASSET_ID,
    TEST_DEVICE_ID,
    TEST_ROBOT_SN,
    TEST_VERSION_ID,
    build_sample_package,
)


class FakeRuntime:
    """In-memory mock for liblicense_runtime.so returning pipe/tmp fds for cross-platform testing."""

    def __init__(self, wb_ver: str = "hiwb/1.0.0+wb/1", fail_unseal: bool = False) -> None:
        self.wb_ver = wb_ver
        self.fail_unseal = fail_unseal
        self.unseal_calls = 0

    def get_wb_ver(self, _so_path: Path) -> str:
        return self.wb_ver

    def unseal_and_load(
        self,
        so_path: Path,
        bin_path: Path,
        aad_bytes: bytes,
        wrap_blob: bytes,
        device_id_hex: str,
        enc_paths: List[Path],
    ) -> List[int]:
        assert bin_path.is_file()
        self.unseal_calls += 1
        if self.fail_unseal:
            raise ModelEdgeError("E_UNSEAL_FAILED", "mock unseal failure")
        fds: List[int] = []
        for enc in enc_paths:
            r_fd, w_fd = os.pipe()
            os.set_inheritable(r_fd, True)
            os.write(w_fd, b"DECRYPTED:" + enc.name.encode("utf-8"))
            os.close(w_fd)
            fds.append(r_fd)
        return fds


def _make_cfg(tmp_path: Path, socket_name: str = "proxy.sock") -> EdgeConfig:
    home = tmp_path / "pilot_home"
    return EdgeConfig(
        pilot_proxy_home=home,
        socket_path=str(tmp_path / socket_name),
        listen_addr=None,
        deviceid_helper_path="/nonexistent/deviceid-helper",
        robot_sn=TEST_ROBOT_SN,
        config_path=tmp_path / "edge.yaml",
    )


def test_atomic_install_permissions_and_idempotency(tmp_path: Path):
    pkg = build_sample_package(tmp_path / "usb")
    cfg = _make_cfg(tmp_path)

    res1 = install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.1.0+wb/1")
    assert res1.idempotent is False
    assert res1.proxy_visible is False  # offline install does not fail when proxy is stopped
    assert res1.install_dir.is_dir()

    # Check §3 permissions
    assert stat.S_IMODE(cfg.models_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((res1.install_dir / "security" / "model_key_wrap.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((res1.install_dir / "lib" / "liblicense_runtime.so").stat().st_mode) == 0o700
    assert stat.S_IMODE((res1.install_dir / "lib" / "device_whitebox.bin").stat().st_mode) == 0o600
    assert stat.S_IMODE((res1.install_dir / "protected").stat().st_mode) == 0o700
    assert stat.S_IMODE((res1.install_dir / "scripts" / "start.sh").stat().st_mode) == 0o755

    # Step 5: idempotent re-install
    res2 = install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.1.0+wb/1")
    assert res2.idempotent is True


def test_install_failure_leaves_no_partial_directory(tmp_path: Path):
    pkg = build_sample_package(tmp_path / "usb")
    (pkg / "resources" / "config.yaml").write_text("corrupted", encoding="utf-8")
    cfg = _make_cfg(tmp_path)

    with pytest.raises(ModelEdgeError) as exc:
        install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")
    assert exc.value.code == E_CHECKSUM
    assert not (cfg.models_dir / TEST_ASSET_ID / TEST_VERSION_ID).exists()


def test_fused_verification_order_and_diagnosable_errors(tmp_path: Path):
    pkg = build_sample_package(tmp_path / "usb")
    cfg = _make_cfg(tmp_path)
    install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")

    # ③b wb_ver major mismatch -> E_TABLE_VERSION_MISMATCH
    mgr_bad_ver = ModelManager(
        cfg,
        runtime=FakeRuntime(wb_ver="hiwb/2.0.0+wb/2"),
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
    )
    with pytest.raises(ModelEdgeError) as e_ver:
        mgr_bad_ver.start_model(TEST_ASSET_ID)
    assert e_ver.value.code == E_TABLE_VERSION_MISMATCH

    # ④ Expired -> E_EXPIRED (403)
    mgr_expired = ModelManager(
        cfg,
        runtime=FakeRuntime(),
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
        now_fn=lambda: datetime(2028, 1, 1, tzinfo=timezone.utc),
    )
    with pytest.raises(ModelEdgeError) as e_exp:
        mgr_expired.start_model(TEST_ASSET_ID)
    assert e_exp.value.code == E_EXPIRED
    assert e_exp.value.http_status == 403

    # ⑤ Cross-device -> E_DEVICE_MISMATCH (not E_UNSEAL_FAILED)
    mgr_bad_dev = ModelManager(
        cfg,
        runtime=FakeRuntime(),
        device_id_fn=lambda: "b" * 64,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
    )
    with pytest.raises(ModelEdgeError) as e_dev:
        mgr_bad_dev.start_model(TEST_ASSET_ID)
    assert e_dev.value.code == E_DEVICE_MISMATCH
    assert e_dev.value.http_status == 403

    # ⑥ SN conflict -> E_SN_MISMATCH
    mgr_bad_sn = ModelManager(
        cfg,
        runtime=FakeRuntime(),
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: "WRONG-SN",
    )
    with pytest.raises(ModelEdgeError) as e_sn:
        mgr_bad_sn.start_model(TEST_ASSET_ID)
    assert e_sn.value.code == E_SN_MISMATCH
    assert e_sn.value.http_status == 403


def test_start_memfd_bootstrap_d9_expiry_and_restart_recovery(tmp_path: Path):
    probe_out = tmp_path / "probe.json"
    start_sh = (
        "#!/usr/bin/env bash\n"
        "set -e\n"
        "python3 -c \""
        "import json, os, sys, time; "
        "fd_map = json.loads(os.environ['CLOUDROBO_MEMFD_MAP']); "
        "fd = fd_map['car_controller.ik']; "
        "data = os.read(fd, 64).decode('utf-8'); "
        "has_finder = any(type(f).__name__ == 'MemExtFinder' for f in sys.meta_path); "
        "open('{0}', 'w').write(json.dumps({{"
        "'has_finder': has_finder, 'data': data, 'dont_write_bytecode': os.environ.get('PYTHONDONTWRITEBYTECODE'), "
        "'model_version': os.environ.get('MODEL_VERSION')"
        "}})); "
        "time.sleep(60)"
        "\"\n"
    ).format(probe_out)

    pkg = build_sample_package(tmp_path / "usb", start_sh_body=start_sh)
    cfg = _make_cfg(tmp_path)
    install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")

    current_time = [datetime(2026, 12, 1, tzinfo=timezone.utc)]
    rt = FakeRuntime()
    mgr = ModelManager(
        cfg,
        runtime=rt,
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
        now_fn=lambda: current_time[0],
    )

    try:
        res = mgr.start_model(TEST_ASSET_ID)
        assert res["state"] == "RUNNING"
        pid = res["pid"]
        assert pid > 0
        assert rt.unseal_calls == 1

        # Wait briefly for probe script to write verification output
        for _ in range(40):
            if probe_out.is_file():
                break
            time.sleep(0.05)
        assert probe_out.is_file()
        probe = json.loads(probe_out.read_text(encoding="utf-8"))
        assert probe["has_finder"] is True
        assert probe["data"] == "DECRYPTED:ik.so.enc"
        assert probe["dont_write_bytecode"] == "1"
        assert probe["model_version"] == TEST_VERSION_ID

        # Idempotent start returns existing RUNNING state without re-unsealing
        res_again = mgr.start_model(TEST_ASSET_ID)
        assert res_again["pid"] == pid
        assert rt.unseal_calls == 1

        # D9 Plan A: once time passes expires_at, running process stays alive, status shows EXPIRED
        current_time[0] = datetime(2028, 1, 1, tzinfo=timezone.utc)
        st = mgr.get_model(TEST_ASSET_ID)
        assert st["state"] == "EXPIRED"
        assert st["pid"] == pid

        # Crash recovery: a new ModelManager instance picks up the running process from state.json
        mgr2 = ModelManager(
            cfg,
            runtime=FakeRuntime(),
            device_id_fn=lambda: TEST_DEVICE_ID,
            robot_sn_fn=lambda: TEST_ROBOT_SN,
            now_fn=lambda: datetime(2026, 12, 2, tzinfo=timezone.utc),
        )
        st2 = mgr2.get_model(TEST_ASSET_ID)
        assert st2["state"] == "RUNNING"
        assert st2["pid"] == pid
    finally:
        mgr.stop_model(TEST_ASSET_ID)

    assert mgr.get_model(TEST_ASSET_ID)["state"] == "STOPPED"


def test_install_lock_causes_busy_on_start(tmp_path: Path):
    pkg = build_sample_package(tmp_path / "usb")
    cfg = _make_cfg(tmp_path)
    install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")

    lock_file = cfg.models_dir / TEST_ASSET_ID / ".install.lock"
    lock_file.write_text(json.dumps({"pid": os.getpid(), "starttime": None}), encoding="utf-8")
    mgr = ModelManager(
        cfg,
        runtime=FakeRuntime(),
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
    )
    with pytest.raises(ModelEdgeError) as exc:
        mgr.start_model(TEST_ASSET_ID)
    assert exc.value.code == E_BUSY
    assert exc.value.http_status == 409


def test_stale_install_lock_auto_cleaned_after_power_loss(tmp_path: Path):
    pkg = build_sample_package(tmp_path / "usb")
    cfg = _make_cfg(tmp_path)
    install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")

    asset_dir = cfg.models_dir / TEST_ASSET_ID
    dead_pid = 99999999
    lock_file = asset_dir / ".install.lock"
    lock_file.write_text(json.dumps({"pid": dead_pid, "starttime": 12345}), encoding="utf-8")
    orphan_tmp = asset_dir / ".tmp-0.1.4-{0}".format(dead_pid)
    orphan_tmp.mkdir()
    (orphan_tmp / "partial.txt").write_text("leftover", encoding="utf-8")

    mgr = ModelManager(
        cfg,
        runtime=FakeRuntime(),
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
    )
    try:
        res = mgr.start_model(TEST_ASSET_ID)
        assert res["state"] == "RUNNING"
        assert not lock_file.exists()
        assert not orphan_tmp.exists()
    finally:
        mgr.stop_model(TEST_ASSET_ID)


def test_unix_socket_and_tcp_rest_server_end_to_end(tmp_path: Path):
    import shutil
    import tempfile

    pkg = build_sample_package(tmp_path / "usb")
    sock_dir = Path(tempfile.mkdtemp(prefix="pp_", dir="/tmp"))
    sock_path = str(sock_dir / "p.sock")
    cfg = _make_cfg(tmp_path)
    cfg.socket_path = sock_path
    install_package(pkg, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")

    mgr = ModelManager(
        cfg,
        runtime=FakeRuntime(),
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
    )
    server = create_server(mgr, socket_path=sock_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = PilotProxyClient(socket_path=sock_path)
        assert client.health() == {"status": "ok"}
        listed = client.list_models()
        assert len(listed["models"]) == 1
        assert listed["models"][0]["asset_id"] == TEST_ASSET_ID

        started = client.start_model(TEST_ASSET_ID)
        assert started["state"] == "RUNNING"
        stopped = client.stop_model(TEST_ASSET_ID)
        assert stopped["state"] == "STOPPED"
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(sock_dir, ignore_errors=True)

    # Also verify loopback TCP debug mode
    tcp_server = create_server(mgr, listen_addr="127.0.0.1:0")
    tcp_port = tcp_server.server_address[1]
    tcp_thread = threading.Thread(target=tcp_server.serve_forever, daemon=True)
    tcp_thread.start()
    try:
        tcp_client = PilotProxyClient(listen_addr="127.0.0.1:{0}".format(tcp_port))
        assert tcp_client.health() == {"status": "ok"}
    finally:
        tcp_server.shutdown()
        tcp_server.server_close()


def test_multi_version_start_conflict_and_stop_script_resolution(tmp_path: Path):
    marker_012 = tmp_path / "stopped_012.txt"
    marker_013 = tmp_path / "stopped_013.txt"

    pkg_012 = build_sample_package(tmp_path / "usb_012", version_id="0.1.2")
    (pkg_012 / "scripts" / "stop.sh").write_text(
        "#!/usr/bin/env bash\necho 0.1.2 > '{0}'\n".format(marker_012),
        encoding="utf-8",
    )
    os.chmod(pkg_012 / "scripts" / "stop.sh", 0o755)
    from cloudrobo_model.common.package import generate_checksums_v2

    generate_checksums_v2(pkg_012)

    pkg_013 = build_sample_package(tmp_path / "usb_013", version_id="0.1.3")
    (pkg_013 / "scripts" / "stop.sh").write_text(
        "#!/usr/bin/env bash\necho 0.1.3 > '{0}'\n".format(marker_013),
        encoding="utf-8",
    )
    os.chmod(pkg_013 / "scripts" / "stop.sh", 0o755)
    generate_checksums_v2(pkg_013)

    cfg = _make_cfg(tmp_path)
    install_package(pkg_012, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")
    install_package(pkg_013, cfg, runtime_wb_ver_fn=lambda _: "hiwb/1.0.0+wb/1")

    mgr = ModelManager(
        cfg,
        runtime=FakeRuntime(),
        device_id_fn=lambda: TEST_DEVICE_ID,
        robot_sn_fn=lambda: TEST_ROBOT_SN,
    )

    try:
        # Start older version 0.1.2 explicitly
        res = mgr.start_model(TEST_ASSET_ID, version_id="0.1.2")
        assert res["state"] == "RUNNING"
        assert res["running_version"] == "0.1.2"
        pid = res["pid"]

        # Same version start is idempotent
        same = mgr.start_model(TEST_ASSET_ID, version_id="0.1.2")
        assert same["pid"] == pid

        # Starting a different version while 0.1.2 is running returns 409 E_BUSY
        with pytest.raises(ModelEdgeError) as exc:
            mgr.start_model(TEST_ASSET_ID, version_id="0.1.3")
        assert exc.value.code == E_BUSY
        assert exc.value.http_status == 409
    finally:
        mgr.stop_model(TEST_ASSET_ID)

    # stop.sh from the actually running version (0.1.2) was invoked, not latest (0.1.3)
    assert marker_012.is_file()
    assert not marker_013.exists()

