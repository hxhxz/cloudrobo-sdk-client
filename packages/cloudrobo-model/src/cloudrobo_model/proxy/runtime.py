"""ctypes adapter for liblicense_runtime.so (prefers zero-exposure wb_unseal_and_load)."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import List

from ..common.errors import E_ALGO_LOAD, E_RUNTIME_LOAD, E_UNSEAL_FAILED, ModelEdgeError


class _WbTable(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
    ]


class LicenseRuntimeAdapter:
    """Loads liblicense_runtime.so and executes whitebox unseal + memfd decryption."""

    def _load_cdll(self, so_path: Path) -> ctypes.CDLL:
        try:
            return ctypes.CDLL(str(so_path))
        except OSError as e:
            raise ModelEdgeError(
                E_RUNTIME_LOAD,
                "Failed to load {0}: {1}".format(so_path, e),
            )

    def get_wb_ver(self, so_path: Path) -> str:
        lib = self._load_cdll(so_path)
        try:
            fn = lib.wb_ver
            fn.restype = ctypes.c_char_p
            fn.argtypes = []
            raw = fn()
        except AttributeError as e:
            raise ModelEdgeError(E_RUNTIME_LOAD, "liblicense_runtime.so missing wb_ver(): {0}".format(e))
        if not raw:
            raise ModelEdgeError(E_RUNTIME_LOAD, "wb_ver() returned empty version")
        return raw.decode("utf-8", errors="replace")

    def unseal_and_load(
        self,
        so_path: Path,
        bin_path: Path,
        aad_bytes: bytes,
        wrap_blob: bytes,
        device_id_hex: str,
        enc_paths: List[Path],
    ) -> List[int]:
        """Unseal and decrypt all .enc units into memfds using standalone device_whitebox.bin.

        Prefers the converged one-shot C ABI `wb_unseal_and_load` so plaintext model_key
        never crosses the C/Python boundary. Falls back to `wb_unseal` + `wb_load_enc` +
        `wb_zero` using a mutable ctypes buffer (never Python `bytes`) if only legacy ABI
        is exported.
        """
        try:
            table_bytes = bin_path.read_bytes()
        except OSError as e:
            raise ModelEdgeError(
                E_RUNTIME_LOAD,
                "Failed to read whitebox table {0}: {1}".format(bin_path, e),
            )
        table_buf = ctypes.create_string_buffer(table_bytes, len(table_bytes))
        wb_table = _WbTable(ctypes.addressof(table_buf), len(table_bytes))

        lib = self._load_cdll(so_path)
        if hasattr(lib, "wb_unseal_and_load"):
            return self._call_one_shot(lib, wb_table, aad_bytes, wrap_blob, device_id_hex, enc_paths)
        return self._call_legacy(lib, wb_table, aad_bytes, wrap_blob, device_id_hex, enc_paths)

    def _call_one_shot(
        self,
        lib: ctypes.CDLL,
        wb_table: _WbTable,
        aad_bytes: bytes,
        wrap_blob: bytes,
        device_id_hex: str,
        enc_paths: List[Path],
    ) -> List[int]:
        count = len(enc_paths)
        c_paths = (ctypes.c_char_p * count)(*[os.fsencode(str(p)) for p in enc_paths])
        out_fds = (ctypes.c_int * count)(*([-1] * count))

        fn = lib.wb_unseal_and_load
        fn.restype = ctypes.c_int
        fn.argtypes = [
            ctypes.POINTER(_WbTable),
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_int),
        ]
        rc = fn(
            ctypes.byref(wb_table),
            aad_bytes,
            len(aad_bytes),
            wrap_blob,
            len(wrap_blob),
            device_id_hex.encode("ascii"),
            c_paths,
            count,
            out_fds,
        )
        if rc != 0:
            for fd in out_fds:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise ModelEdgeError(E_UNSEAL_FAILED, "wb_unseal_and_load failed with code {0}".format(rc))
        return [int(fd) for fd in out_fds]

    def _call_legacy(
        self,
        lib: ctypes.CDLL,
        wb_table: _WbTable,
        aad_bytes: bytes,
        wrap_blob: bytes,
        device_id_hex: str,
        enc_paths: List[Path],
    ) -> List[int]:
        try:
            wb_unseal = lib.wb_unseal
            wb_load_enc = lib.wb_load_enc
            wb_zero = lib.wb_zero
        except AttributeError as e:
            raise ModelEdgeError(
                E_RUNTIME_LOAD,
                "liblicense_runtime.so missing required symbols: {0}".format(e),
            )

        wb_unseal.restype = ctypes.c_int
        wb_unseal.argtypes = [
            ctypes.POINTER(_WbTable),
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        wb_load_enc.restype = ctypes.c_int
        wb_load_enc.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
        wb_zero.restype = None
        wb_zero.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

        # Mutable ctypes buffer only (Q2 ruling: never convert model_key to immutable bytes)
        key_buf = ctypes.create_string_buffer(32)
        fds: List[int] = []
        try:
            rc = wb_unseal(
                ctypes.byref(wb_table),
                aad_bytes,
                len(aad_bytes),
                wrap_blob,
                len(wrap_blob),
                device_id_hex.encode("ascii"),
                key_buf,
            )
            if rc != 0:
                raise ModelEdgeError(E_UNSEAL_FAILED, "wb_unseal failed with code {0}".format(rc))

            for enc_path in enc_paths:
                fd_out = ctypes.c_int(-1)
                lrc = wb_load_enc(key_buf, os.fsencode(str(enc_path)), ctypes.byref(fd_out))
                if lrc != 0 or fd_out.value < 0:
                    raise ModelEdgeError(
                        E_ALGO_LOAD,
                        "wb_load_enc failed for {0} with code {1}".format(enc_path.name, lrc),
                    )
                fds.append(int(fd_out.value))
            return fds
        except Exception:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        finally:
            wb_zero(ctypes.addressof(key_buf), 32)
