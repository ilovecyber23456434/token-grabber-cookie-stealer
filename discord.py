from __future__ import annotations

import os
import re
from pathlib import Path

from crypto import chromium_master_key, decrypt_chromium_value, safe_b64decode
from models import DiscordToken

try:
    from phoenix import extract_phoenix_tokens
except Exception:  # pragma: no cover - keeps the scanner usable without the module
    extract_phoenix_tokens = None

if os.name == "nt":
    _APPDATA = Path(
        os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming")
    )
    _EXTRA_APPS: dict[str, Path] = {}
else:
    _APPDATA = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    _HOME = Path.home()
    _EXTRA_APPS = {
        "Discord (Flatpak)": _HOME / ".var" / "app" / "com.discordapp.Discord" / "config" / "discord",
        "Discord Canary (Flatpak)": _HOME / ".var" / "app" / "com.discordapp.DiscordCanary" / "config" / "discordcanary",
        "Discord PTB (Flatpak)": _HOME / ".var" / "app" / "com.discordapp.DiscordPTB" / "config" / "discordptb",
        "Discord (Snap)": _HOME / "snap" / "discord" / "current" / ".config" / "discord",
    }

DISCORD_APP_DIRS: dict[str, Path] = {
    "Discord": _APPDATA / "discord",
    "Discord Canary": _APPDATA / "discordcanary",
    "Discord PTB": _APPDATA / "discordptb",
    "Discord Development": _APPDATA / "discorddevelopment",
    "Lightcord": _APPDATA / "Lightcord",
}
DISCORD_APP_DIRS.update(_EXTRA_APPS)

_ENCRYPTED_MARKER = re.compile(rb"dQw4w9WgXcQ:([A-Za-z0-9+/=\r\n]+)")
_TOKEN_PATTERNS = (
    re.compile(r"[\w-]{24,}\.[\w-]{6}\.[\w-]{25,}"),
    re.compile(r"mfa\.[\w-]{20,}"),
)
_MAX_FILE_BYTES = 96 * 1024 * 1024
_NOISE = ("<", "undefined", "null", "http://", "https://", "discord.com/", "ejx", "x9")
_TOKEN_STRUCTURE = re.compile(r"^[A-Za-z0-9_-]{18,32}\.[A-Za-z0-9_-]{6,8}\.[A-Za-z0-9_-]{25,60}$")


def _candidate_files(base: Path) -> list[Path]:
    files: list[Path] = []
    leveldb = base / "Local Storage" / "leveldb"
    if leveldb.is_dir():
        try:
            entries = list(leveldb.iterdir())
        except OSError:
            entries = []
        files.extend(
            p for p in entries
            if p.is_file() and p.suffix.lower() in {".ldb", ".log", ".manifest"}
        )
    for name in ("Local State", "Preferences", "Dumps", "logs"):
        candidate = base / name
        if candidate.is_file():
            files.append(candidate)
        elif candidate.is_dir():
            try:
                files.extend(p for p in candidate.rglob("*") if p.is_file())
            except OSError:
                continue
    return files


def _token_from_bytes(
    data: bytes,
    master_key: bytes | None,
    abe_key: bytes | None = None,
) -> list[str]:
    found: list[str] = []
    for match in _ENCRYPTED_MARKER.finditer(data):
        enc = safe_b64decode(match.group(1))
        if not enc:
            continue
        key = abe_key if enc[:3] == b"v20" else master_key
        value = decrypt_chromium_value(
            enc, key, host_key="discord.com", schema_version=24
        ).strip().strip('"')
        if value and not value.startswith("<") and len(value) >= 30:
            found.append(value)
    return found


def _token_from_text(data: bytes) -> list[str]:
    text = data.decode("latin-1", errors="ignore")
    return [m.group(0) for pat in _TOKEN_PATTERNS for m in pat.finditer(text)]


def _looks_like_token(value: str) -> bool:
    if len(value) < 30 or any(value.lower().startswith(n) for n in _NOISE):
        return False
    if value.startswith("mfa."):
        return len(value) >= 30 and len(value) <= 160
    return bool(_TOKEN_STRUCTURE.fullmatch(value))


def _user_hint(token: str) -> str | None:
    first = token.split(".", 1)[0]
    return first if first.isdigit() and len(first) >= 15 else None


def extract_discord_tokens(progress=None) -> list[DiscordToken]:
    results: list[DiscordToken] = []
    seen: set[str] = set()

    for name, base in DISCORD_APP_DIRS.items():
        if not base.is_dir():
            continue
        local_state = base / "Local State"
        master_key = chromium_master_key(local_state) if local_state.is_file() else None

        for file in _candidate_files(base):
            if progress:
                progress(f"discord: {name}/{file.name}")
            try:
                if file.stat().st_size > _MAX_FILE_BYTES:
                    continue
                data = file.read_bytes()
            except OSError:
                continue

            for token in _token_from_bytes(data, master_key) + _token_from_text(data):
                if not _looks_like_token(token) or token in seen:
                    continue
                seen.add(token)
                results.append(
                    DiscordToken(
                        source=f"{name} ({file.name})",
                        token=token,
                        user_hint=_user_hint(token),
                    )
                )

    # Discord Phoenix (the native Rust client) does not write a Chromium
    # LevelDB at all.  Its session token lives in the OS credential store.
    if extract_phoenix_tokens is not None:
        if progress:
            progress("phoenix: reading OS credential store")
        try:
            phoenix_tokens = extract_phoenix_tokens(progress=progress)
        except Exception as exc:  # never let one backend break the scan
            if progress:
                progress(f"phoenix: credential read failed ({type(exc).__name__})")
            phoenix_tokens = []
        for token in phoenix_tokens or []:
            if not token.token or token.token in seen:
                continue
            seen.add(token.token)
            results.append(token)

    return results


scan_token_blobs = _token_from_bytes
scan_plaintext_tokens = _token_from_text
valid_token = _looks_like_token
