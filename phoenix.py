from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

from models import DiscordToken

LogFn = Callable[[str], None]

# Phoenix (Discord's native Rust client) keeps the session token in the OS
# credential store, not in a Chromium LevelDB.  On Windows the credential
# target is "<user-id>:token.com.discord.libdiscord.storage"; Phoenix also
# writes a "multi:" copy for the account switcher.
PHOENIX_SERVICE = "com.discord.libdiscord.storage"
PHOENIX_TARGET_RE = re.compile(
    rf"^(?:multi:)?(?P<user_id>\d{{15,25}}):token\.{re.escape(PHOENIX_SERVICE)}$",
    re.IGNORECASE,
)
PHOENIX_TOKEN_RE = re.compile(
    r"^(?:mfa\.[A-Za-z0-9_-]{20,}|"
    r"[A-Za-z0-9_-]{18,32}\.[A-Za-z0-9_-]{6,8}\.[A-Za-z0-9_-]{25,60})$"
)

_MAX_CREDENTIAL_BYTES = 16 * 1024

if os.name == "nt":
    from ctypes import wintypes

    class _Credential(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    _CRED_TYPE_GENERIC = 1
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _advapi32.CredEnumerateW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(_Credential))),
    ]
    _advapi32.CredEnumerateW.restype = wintypes.BOOL
    _advapi32.CredReadW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.POINTER(_Credential)),
    ]
    _advapi32.CredReadW.restype = wintypes.BOOL
    _advapi32.CredFree.argtypes = [ctypes.c_void_p]
    _advapi32.CredFree.restype = None
else:
    _Credential = None
    _CRED_TYPE_GENERIC = 1
    _advapi32 = None


def _log(message: str, log: LogFn | None) -> None:
    if log:
        log(message)


def _valid_token(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    token = value.strip().lstrip("\ufeff").strip().strip('"').strip("'").strip()
    if not token or "\x00" in token or any(char.isspace() for char in token):
        return None
    if len(token) < 30 or len(token) > 160:
        return None
    return token if PHOENIX_TOKEN_RE.fullmatch(token) else None


def _decode_blob(raw: bytes) -> str:
    if not raw:
        return ""
    encoding = "utf-16-le"
    if raw[:2] == b"\xff\xfe":
        raw = raw[2:]
    elif raw[:2] == b"\xfe\xff":
        raw = raw[2:]
        encoding = "utf-16-be"

    def clean(value: str) -> str:
        return value.strip().lstrip("\ufeff").strip().strip('"').strip("'").strip()

    text = clean(raw.decode(encoding, errors="replace").replace("\x00", ""))
    fallback = clean(raw.decode("utf-8", errors="ignore").replace("\x00", ""))
    if _valid_token(text):
        return text
    if _valid_token(fallback):
        return fallback
    return text or fallback


def _credential_blob(credential: _Credential) -> bytes:
    size = int(credential.CredentialBlobSize)
    if size <= 0 or not credential.CredentialBlob:
        return b""
    size = min(size, _MAX_CREDENTIAL_BYTES)
    return ctypes.string_at(credential.CredentialBlob, size)


def _enumerate_windows_credentials() -> list[tuple[str, str, bytes]]:
    if os.name != "nt" or _advapi32 is None:
        return []

    count = wintypes.DWORD()
    credentials = ctypes.POINTER(ctypes.POINTER(_Credential))()
    if not _advapi32.CredEnumerateW(
        None, 0, ctypes.byref(count), ctypes.byref(credentials)
    ):
        return []
    if not credentials:
        return []

    found: list[tuple[str, str, bytes]] = []
    try:
        for index in range(int(count.value)):
            entry = credentials[index]
            if not entry:
                continue
            credential = entry.contents
            if credential.Type != _CRED_TYPE_GENERIC:
                continue
            found.append(
                (
                    credential.TargetName or "",
                    credential.UserName or "",
                    _credential_blob(credential),
                )
            )
    finally:
        _advapi32.CredFree(credentials)
    return found


def _read_windows_credential(target: str) -> bytes | None:
    if os.name != "nt" or _advapi32 is None:
        return None
    credential = ctypes.POINTER(_Credential)()
    if not _advapi32.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(credential)):
        return None
    try:
        if not credential:
            return None
        return _credential_blob(credential.contents)
    finally:
        _advapi32.CredFree(credential)


def phoenix_data_dirs() -> list[Path]:
    candidates: list[Path] = []

    override = os.environ.get("LIBDISCORD_DATA_DIR")
    if override:
        candidates.append(Path(os.path.expanduser(override)))

    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            candidates.extend(
                (
                    Path(local) / "DiscordPhoenix",
                    Path(local) / "Discord Phoenix",
                )
            )
    elif sys.platform == "darwin":
        support = Path.home() / "Library" / "Application Support"
        candidates.extend(
            (
                support / "libdiscord",
                support / "phoenix",
                support / "DiscordPhoenix",
                support / "discord-phoenix",
            )
        )
    else:
        data_home = Path(
            os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")
        )
        candidates.extend(
            (
                data_home / "discord-phoenix",
                data_home / "DiscordPhoenix",
                Path.home() / ".local" / "share" / "discord-phoenix",
            )
        )

    seen: set[str] = set()
    result: list[Path] = []
    for candidate in candidates:
        try:
            key = str(candidate.resolve()).lower()
        except OSError:
            key = str(candidate).lower()
        if key in seen or not candidate.is_dir():
            continue
        seen.add(key)
        result.append(candidate)
    return result


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def phoenix_accounts() -> tuple[dict[str, str], str | None]:
    """Return {user_id: display label} and the currently signed-in user id."""
    labels: dict[str, str] = {}
    current: str | None = None

    for base in phoenix_data_dirs():
        accounts = _read_json(base / "accounts.json")
        if isinstance(accounts, list):
            for item in accounts:
                if not isinstance(item, dict):
                    continue
                user_id = str(item.get("id") or "").strip()
                if not user_id.isdigit():
                    continue
                name = (
                    item.get("global_name")
                    or item.get("username")
                    or user_id
                )
                discriminator = item.get("discriminator")
                if discriminator and str(discriminator) != "0":
                    name = f"{name}#{discriminator}"
                labels.setdefault(user_id, str(name))

        session = _read_json(base / "session.json")
        if current is None and isinstance(session, dict):
            user_id = str(session.get("user_id") or "").strip()
            if user_id.isdigit():
                current = user_id

        store = base / "store"
        if store.is_dir():
            try:
                children = list(store.iterdir())
            except OSError:
                children = []
            for child in children:
                if child.is_dir() and child.name.isdigit():
                    labels.setdefault(child.name, child.name)

    return labels, current


def _source(user_id: str, labels: dict[str, str], store: str) -> str:
    label = labels.get(user_id)
    if label and label != user_id:
        label = " ".join(str(label).split())
        return f"Phoenix / {label} [{user_id}] ({store})"
    return f"Phoenix [{user_id}] ({store})"


def _windows_tokens(log: LogFn | None) -> list[DiscordToken]:
    labels, current = phoenix_accounts()
    candidates: dict[str, dict[str, DiscordToken]] = {}

    def remember(user_id: str, kind: str, token: str) -> None:
        bucket = candidates.setdefault(user_id, {})
        if kind in bucket:
            return
        bucket[kind] = DiscordToken(
            source=_source(user_id, labels, "Windows Credential Manager"),
            token=token,
            user_hint=user_id,
        )
        _log(f"phoenix: {kind} credential found for {user_id}", log)

    for target, _user_name, blob in _enumerate_windows_credentials():
        match = PHOENIX_TARGET_RE.fullmatch(target)
        if not match:
            continue
        user_id = match.group("user_id")
        token = _valid_token(_decode_blob(blob))
        if not token:
            continue
        kind = "multi" if target.lower().startswith("multi:") else "single"
        remember(user_id, kind, token)

    # Phoenix writes the same token to a "single" and a "multi" entry.  The
    # official bridge prefers "single" and only falls back to "multi"; do the
    # same so a stale copy never produces a second result for one account.
    # A locked credential store can also make enumeration fail, so read the
    # accounts known from accounts.json/session.json as a second pass.
    known = list(labels)
    if current and current not in known:
        known.insert(0, current)
    for user_id in known:
        bucket = candidates.setdefault(user_id, {})
        if "single" not in bucket:
            blob = _read_windows_credential(
                f"{user_id}:token.{PHOENIX_SERVICE}"
            )
            token = _valid_token(_decode_blob(blob or b""))
            if token:
                remember(user_id, "single", token)
        if "single" not in bucket and "multi" not in bucket:
            blob = _read_windows_credential(
                f"multi:{user_id}:token.{PHOENIX_SERVICE}"
            )
            token = _valid_token(_decode_blob(blob or b""))
            if token:
                remember(user_id, "multi", token)

    tokens: dict[str, DiscordToken] = {}
    for bucket in candidates.values():
        entry = bucket.get("single") or bucket.get("multi")
        if entry is not None:
            tokens.setdefault(entry.token, entry)

    ordered = list(tokens.values())
    if current:
        ordered.sort(key=lambda item: item.user_hint != current)
    return ordered


def _run(command: list[str], timeout: float = 5.0) -> str:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    return (result.stdout or "").strip()


def _linux_keyring_token(user_id: str) -> str | None:
    for account in (f"{user_id}:token", f"multi:{user_id}:token"):
        commands = (
            ["secret-tool", "lookup", "service", PHOENIX_SERVICE, "username", account],
            ["secret-tool", "lookup", "service", PHOENIX_SERVICE, "account", account],
            ["secret-tool", "lookup", "application", PHOENIX_SERVICE, "username", account],
        )
        for command in commands:
            token = _valid_token(_run(command))
            if token:
                return token
    return None


def _macos_keyring_token(user_id: str) -> str | None:
    for account in (f"{user_id}:token", f"multi:{user_id}:token"):
        commands = (
            [
                "security", "find-generic-password",
                "-s", PHOENIX_SERVICE,
                "-a", account,
                "-w",
            ],
            [
                "security", "find-generic-password",
                "-s", f"{account}.{PHOENIX_SERVICE}",
                "-w",
            ],
        )
        for command in commands:
            token = _valid_token(_run(command))
            if token:
                return token
    return None


def _keyring_tokens(log: LogFn | None) -> list[DiscordToken]:
    labels, current = phoenix_accounts()
    users = list(labels)
    if current and current not in users:
        users.insert(0, current)

    tokens: dict[str, DiscordToken] = {}
    for user_id in users:
        if sys.platform == "darwin":
            token = _macos_keyring_token(user_id)
            store = "macOS Keychain"
        else:
            token = _linux_keyring_token(user_id)
            store = "Secret Service"
        if not token or token in tokens:
            continue
        _log(f"phoenix: keyring entry found for {user_id}", log)
        tokens[token] = DiscordToken(
            source=_source(user_id, labels, store),
            token=token,
            user_hint=user_id,
        )

    ordered = list(tokens.values())
    if current:
        ordered.sort(key=lambda item: item.user_hint != current)
    return ordered


def extract_phoenix_tokens(progress: LogFn | None = None) -> list[DiscordToken]:
    """Read Discord Phoenix session tokens from the operating-system keyring."""
    if os.name == "nt":
        return _windows_tokens(progress)
    if sys.platform == "darwin" or sys.platform.startswith("linux"):
        return _keyring_tokens(progress)
    return []
