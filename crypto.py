from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

try:
    from ctypes import wintypes
except (ImportError, ValueError):
    wintypes = None

try:
    from Crypto.Cipher import AES
except ImportError:
    AES = None

_AES_PREFIXES = (b"v10", b"v11", b"v20")
_MAX_BLOB_BYTES = 16 * 1024 * 1024


def is_windows() -> bool:
    return sys.platform == "win32"


if wintypes is not None:
    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]
else:
    _DataBlob = None


def dpapi_decrypt(encrypted: bytes, entropy: bytes | None = None) -> bytes | None:
    if not is_windows() or not encrypted:
        return None
    if len(encrypted) > _MAX_BLOB_BYTES:
        return None

    crypt32 = ctypes.windll.crypt32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DataBlob),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    blob_in = _DataBlob(len(encrypted), ctypes.create_string_buffer(encrypted))
    blob_entropy = _DataBlob()
    entropy_buffer = None
    entropy_ptr = None
    if entropy:
        entropy_buffer = ctypes.create_string_buffer(entropy)
        blob_entropy = _DataBlob(len(entropy), entropy_buffer)
        entropy_ptr = ctypes.byref(blob_entropy)

    blob_out = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        entropy_ptr,
        None,
        None,
        0,
        ctypes.byref(blob_out),
    )
    if not ok or not blob_out.pbData:
        return None
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def chromium_master_key(local_state: Path) -> bytes | None:
    try:
        state = json.loads(local_state.read_text(encoding="utf-8"))
        raw = base64.b64decode(state["os_crypt"]["encrypted_key"], validate=False)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if raw.startswith(b"DPAPI"):
        raw = raw[5:]
    return dpapi_decrypt(raw)


def linux_peanuts_key() -> bytes:
    return hashlib.pbkdf2_hmac("sha1", b"peanuts", b"saltysalt", 1, 16)


def _strip_domain_hash(plaintext: bytes, host_key: str | None, schema_version: int) -> bytes:
    if schema_version >= 24 and host_key:
        domain_hash = hashlib.sha256(host_key.encode("utf-8")).digest()
        if plaintext[:32] == domain_hash:
            return plaintext[32:]
    return plaintext


def _decrypt_linux_cbc(encrypted_value: bytes, master_key: bytes | None) -> bytes | None:
    if AES is None:
        return None
    key = master_key or linux_peanuts_key()
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv=b" " * 16)
        plaintext = cipher.decrypt(encrypted_value[3:])
    except Exception:
        return None
    if not plaintext:
        return None
    pad = plaintext[-1]
    if 1 <= pad <= AES.block_size and plaintext.endswith(bytes([pad]) * pad):
        plaintext = plaintext[:-pad]
    return plaintext


def app_bound_blob(local_state: Path) -> str | None:
    try:
        state = json.loads(local_state.read_text(encoding="utf-8"))
        value = state["os_crypt"]["app_bound_encrypted_key"]
        return value or None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def decrypt_chromium_value(
    encrypted_value: bytes,
    master_key: bytes | None,
    host_key: str | None = None,
    schema_version: int = 0,
) -> str:
    if not encrypted_value:
        return ""

    if encrypted_value[:3] in _AES_PREFIXES:
        prefix = encrypted_value[:3].decode("ascii", "replace")
        if encrypted_value[:3] in (b"v10", b"v11") and not is_windows():
            plaintext = _decrypt_linux_cbc(encrypted_value, master_key)
            if plaintext is None:
                return f"<encrypted:{prefix} missing-key>"
            plaintext = _strip_domain_hash(plaintext, host_key, schema_version)
            return plaintext.decode("utf-8", errors="replace")
        if not master_key or AES is None:
            return f"<encrypted:{prefix} missing-key>"
        try:
            nonce = encrypted_value[3:15]
            payload = encrypted_value[15:]
            if len(nonce) != 12 or len(payload) < 17:
                return "<decrypt-error:truncated-blob>"
            cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(payload[:-16], payload[-16:])
            plaintext = _strip_domain_hash(plaintext, host_key, schema_version)
            return plaintext.decode("utf-8", errors="replace")
        except Exception as exc:
            return f"<decrypt-error:{type(exc).__name__}>"

    plain = dpapi_decrypt(encrypted_value)
    if plain is not None:
        return plain.decode("utf-8", errors="replace")
    try:
        return encrypted_value.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        return "<unreadable>"


def decode_app_bound_blob(b64_value: str) -> bytes | None:
    try:
        raw = base64.b64decode(b64_value, validate=False)
    except Exception:
        return None
    if not raw:
        return None
    return raw[4:] if raw.startswith(b"APPB") else raw


def safe_b64decode(value: Any) -> bytes | None:
    if not isinstance(value, (str, bytes, bytearray)):
        return None
    data = value if isinstance(value, bytes) else value.encode("ascii", "ignore")
    data = b"".join(data.split())
    data += b"=" * ((4 - len(data) % 4) % 4)
    try:
        return base64.b64decode(data, validate=False)
    except Exception:
        return None
