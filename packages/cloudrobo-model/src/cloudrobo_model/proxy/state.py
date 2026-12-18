"""Persistent non-secret process state store and crash recovery for pilot-proxy."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Optional


@dataclass
class ProcessRecord:
    asset_id: str
    running_version: Optional[str]
    state: str
    pid: Optional[int]
    starttime: Optional[int]
    started_at: Optional[str]
    deployment_mode: str = "BARE_PROCESS"
    last_error: Optional[str] = None


def read_proc_starttime(pid: int) -> Optional[int]:
    """Read Linux /proc/<pid>/stat field 22 (starttime) to guard against PID reuse."""
    stat_path = Path("/proc/{0}/stat".format(pid))
    if not stat_path.is_file():
        return None
    try:
        content = stat_path.read_text(encoding="utf-8", errors="ignore")
        rparen = content.rfind(")")
        if rparen < 0:
            return None
        fields = content[rparen + 2 :].split()
        # Field 3 is index 0 after ')'; field 22 is index 19.
        if len(fields) > 19:
            return int(fields[19])
    except (OSError, ValueError):
        return None
    return None


def is_process_alive(pid: Optional[int], expected_starttime: Optional[int] = None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return False

    if expected_starttime is not None:
        current_st = read_proc_starttime(pid)
        if current_st is not None and current_st != expected_starttime:
            return False
    return True


class StateStore:
    """Atomic JSON persistence for model runtime states (never stores keys or secrets)."""

    def __init__(self, state_file: Path) -> None:
        self.state_file = state_file

    def load(self) -> Dict[str, ProcessRecord]:
        if not self.state_file.is_file():
            return {}
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, json.JSONDecodeError):
            return {}
        records: Dict[str, ProcessRecord] = {}
        models = raw.get("models", {}) if isinstance(raw, dict) else {}
        for asset_id, item in models.items():
            if not isinstance(item, dict):
                continue
            records[asset_id] = ProcessRecord(
                asset_id=asset_id,
                running_version=item.get("running_version"),
                state=str(item.get("state", "STOPPED")),
                pid=item.get("pid"),
                starttime=item.get("starttime"),
                started_at=item.get("started_at"),
                deployment_mode=str(item.get("deployment_mode", "BARE_PROCESS")),
                last_error=item.get("last_error"),
            )
        return records

    def save(self, records: Dict[str, ProcessRecord]) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "models": {k: asdict(v) for k, v in records.items()},
        }
        tmp_path = self.state_file.with_suffix(".json.tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.state_file)
        try:
            os.chmod(self.state_file, 0o600)
        except OSError:
            pass
