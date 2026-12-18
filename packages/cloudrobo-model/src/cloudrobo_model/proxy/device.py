"""DeviceID helper invocation and robot_sn resolution for pilot-proxy."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

from ..common.config import EdgeConfig
from ..common.errors import E_DEVICE_MISMATCH, E_SN_MISMATCH, ModelEdgeError

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def collect_device_id(helper_path: str, timeout_sec: float = 5.0) -> str:
    """Invoke privileged deviceid-helper via absolute path and validate 64-hex output."""
    path = Path(helper_path)
    if not path.is_absolute():
        raise ModelEdgeError(
            E_DEVICE_MISMATCH,
            "deviceid-helper path must be absolute: {0}".format(helper_path),
        )
    if not path.is_file():
        raise ModelEdgeError(
            E_DEVICE_MISMATCH,
            "deviceid-helper not found at {0}".format(helper_path),
        )
    st = path.stat()
    if st.st_mode & stat.S_IWOTH:
        raise ModelEdgeError(
            E_DEVICE_MISMATCH,
            "deviceid-helper must not be world-writable: {0}".format(helper_path),
        )

    try:
        proc = subprocess.run(
            [str(path)],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise ModelEdgeError(
            E_DEVICE_MISMATCH,
            "Failed to execute deviceid-helper: {0}".format(e),
        )

    if proc.returncode != 0:
        raise ModelEdgeError(
            E_DEVICE_MISMATCH,
            "deviceid-helper exited with code {0}: {1}".format(proc.returncode, proc.stderr.strip()),
        )

    device_id = proc.stdout.strip().splitlines()[0].strip() if proc.stdout.strip() else ""
    if not _HEX64_RE.match(device_id):
        raise ModelEdgeError(
            E_DEVICE_MISMATCH,
            "deviceid-helper returned invalid DeviceID format",
        )
    return device_id


def get_robot_sn(config: EdgeConfig) -> str:
    """Resolve user-configured robot_sn (env CLOUDROBO_ROBOT_SN > edge config)."""
    sn = (os.environ.get("CLOUDROBO_ROBOT_SN") or config.robot_sn or "").strip()
    if not sn:
        raise ModelEdgeError(
            E_SN_MISMATCH,
            "robot_sn is not configured; set it via 'cloudrobo model set-sn <SN>' or CLOUDROBO_ROBOT_SN",
        )
    return sn
