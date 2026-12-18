"""Automatic memfd extension finder injected via PYTHONPATH for algorithm processes.

Loaded automatically by Python at startup (including multiprocessing 'spawn' workers)
when CLOUDROBO_MEMFD_MAP is present in the environment.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import sys
from typing import Dict


class MemExtFinder:
    """MetaPathFinder that loads protected C-extension modules directly from /proc/self/fd/N."""

    def __init__(self, fd_map: Dict[str, int]) -> None:
        self.fd_map = fd_map

    def find_spec(self, fullname, path=None, target=None):  # type: ignore[no-untyped-def]
        fd = self.fd_map.get(fullname)
        if fd is None:
            return None
        fd_path = "/proc/self/fd/{0}".format(fd)
        loader = importlib.machinery.ExtensionFileLoader(fullname, fd_path)
        return importlib.util.spec_from_loader(fullname, loader)


def _install_memfd_finder() -> None:
    raw = os.environ.get("CLOUDROBO_MEMFD_MAP")
    if not raw:
        return
    try:
        parsed = json.loads(raw)
    except Exception:
        return
    if not isinstance(parsed, dict):
        return
    fd_map: Dict[str, int] = {}
    for mod_name, fd_val in parsed.items():
        if isinstance(mod_name, str) and isinstance(fd_val, int) and fd_val >= 0:
            fd_map[mod_name] = fd_val
    if fd_map:
        sys.meta_path.insert(0, MemExtFinder(fd_map))


_install_memfd_finder()
