from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Callable, Iterable

from abe import ABE_BROWSERS, recover_app_bound_key
from crypto import chromium_master_key, decrypt_chromium_value
from models import CookieRow

LogFn = Callable[[str], None]
if os.name == "nt":
    _APPDATA = Path(os.environ.get("APPDATA", ""))
    _LOCAL = Path(os.environ.get("LOCALAPPDATA", ""))

    CHROMIUM_BROWSERS: dict[str, Path] = {
        "Chrome": _LOCAL / "Google" / "Chrome" / "User Data",
        "Edge": _LOCAL / "Microsoft" / "Edge" / "User Data",
        "Brave": _LOCAL / "BraveSoftware" / "Brave-Browser" / "User Data",
        "Vivaldi": _LOCAL / "Vivaldi" / "User Data",
        "Opera": _APPDATA / "Opera Software" / "Opera Stable",
        "Opera GX": _APPDATA / "Opera Software" / "Opera GX Stable",
    }

    FIREFOX_BROWSERS: dict[str, Path] = {
        "Firefox": _APPDATA / "Mozilla" / "Firefox",
        "LibreWolf": _APPDATA / "librewolf",
    }
else:
    _CONFIG = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    _HOME = Path.home()

    CHROMIUM_BROWSERS = {
        "Chrome": _CONFIG / "google-chrome",
        "Edge": _CONFIG / "microsoft-edge",
        "Brave": _CONFIG / "BraveSoftware" / "Brave-Browser",
        "Vivaldi": _CONFIG / "vivaldi",
        "Opera": _CONFIG / "opera",
        "Opera GX": _CONFIG / "opera-gx",
        "Chrome (Flatpak)": _HOME / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome",
        "Chromium (Flatpak)": _HOME / ".var" / "app" / "org.chromium.Chromium" / "config" / "chromium",
        "Edge (Flatpak)": _HOME / ".var" / "app" / "com.microsoft.Edge" / "config" / "microsoft-edge",
        "Brave (Flatpak)": _HOME / ".var" / "app" / "com.brave.Browser" / "config" / "BraveSoftware" / "Brave-Browser",
        "Vivaldi (Flatpak)": _HOME / ".var" / "app" / "com.vivaldi.Vivaldi" / "config" / "vivaldi",
    }

    FIREFOX_BROWSERS = {
        "Firefox": _HOME / ".mozilla" / "firefox",
        "LibreWolf": _HOME / ".librewolf",
        "Firefox (Flatpak)": _HOME / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
        "LibreWolf (Flatpak)": _HOME / ".var" / "app" / "io.gitlab.librewolf-community" / ".librewolf",
    }


def _log(message: str, log: LogFn | None) -> None:
    if log:
        log(message)


def selected(name: str, wanted: set[str]) -> bool:
    return name in wanted or name.split(" (", 1)[0] in wanted


def safe_copy(src: Path) -> Path | None:
    try:
        tmp_dir = Path(tempfile.mkdtemp(prefix="grbtkn_db_"))
        target = tmp_dir / src.name
        shutil.copy2(src, target)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = src.with_name(src.name + suffix)
            if sidecar.is_file():
                try:
                    shutil.copy2(sidecar, tmp_dir / sidecar.name)
                except OSError:
                    pass
        return target
    except OSError:
        return None


def _cleanup_copy(path: Path | None) -> None:
    if not path:
        return
    parent = path.parent
    for candidate in (path,) + tuple(
        parent / f"{path.name}{suffix}" for suffix in ("-wal", "-shm", "-journal")
    ):
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        parent.rmdir()
    except OSError:
        pass


def chromium_profiles(user_data: Path) -> list[tuple[str, Path]]:
    if not user_data.is_dir():
        return []
    candidates: list[Path] = [user_data / "Default"]
    candidates.extend(sorted(p for p in user_data.glob("Profile *") if p.is_dir()))
    candidates.append(user_data)

    seen: set[str] = set()
    profiles: list[tuple[str, Path]] = []
    for path in candidates:
        if not path.is_dir():
            continue
        key = str(path.resolve()).lower()
        if key in seen:
            continue
        seen.add(key)
        profiles.append((path.name, path))
    return profiles


def _connect_copy(path: Path) -> sqlite3.Connection | None:
    try:
        con = sqlite3.connect(str(path), timeout=5)
        con.text_factory = lambda b: b.decode("utf-8", errors="replace")
        return con
    except sqlite3.Error:
        return None


def _schema_version(cur: sqlite3.Cursor) -> int:
    try:
        cur.execute("SELECT value FROM meta WHERE key='version'")
        row = cur.fetchone()
        return int(row[0]) if row else 0
    except (sqlite3.Error, TypeError, ValueError):
        return 0


def extract_chromium_cookies(
    browser: str,
    user_data: Path,
    log: LogFn | None = None,
) -> list[CookieRow]:
    rows: list[CookieRow] = []
    local_state = user_data / "Local State"
    legacy_key = chromium_master_key(local_state) if local_state.is_file() else None
    abe_key: bytes | None = None
    abe_attempted = False

    for profile_name, profile_path in chromium_profiles(user_data):
        cookies_db = profile_path / "Network" / "Cookies"
        if not cookies_db.is_file():
            cookies_db = profile_path / "Cookies"
        if not cookies_db.is_file():
            continue

        _log(f"cookies: {browser}/{profile_name}", log)
        tmp = safe_copy(cookies_db)
        if not tmp:
            _log(f"cookies: cannot copy {cookies_db}", log)
            continue
        con = None
        try:
            con = _connect_copy(tmp)
            if not con:
                continue
            cur = con.cursor()
            schema = _schema_version(cur)
            cur.execute("PRAGMA table_info(cookies)")
            cols = {str(row[1]) for row in cur.fetchall()}
            if "host_key" not in cols:
                continue

            has_value = "value" in cols
            has_enc = "encrypted_value" in cols
            has_same_site = "same_site" in cols
            select = (
                "host_key, name, {value}, {enc}, path, expires_utc, "
                "is_secure, is_httponly, {same_site}"
            ).format(
                value="value" if has_value else "''",
                enc="encrypted_value" if has_enc else "X''",
                same_site="same_site" if has_same_site else "0",
            )
            cur.execute(f"SELECT {select} FROM cookies")
            fetched = cur.fetchall()

            if (
                browser in ABE_BROWSERS
                and not abe_attempted
                and any(enc and bytes(enc)[:3] == b"v20" for _, _, _, enc, *_ in fetched)
            ):
                abe_attempted = True
                abe_key = recover_app_bound_key(browser, user_data, log)

            for host, name, plain_value, enc_value, path, expires_utc, secure, httponly, same_site in fetched:
                value = ""
                enc_bytes = bytes(enc_value) if enc_value else b""
                if enc_bytes:
                    key = abe_key if enc_bytes[:3] == b"v20" else legacy_key
                    value = decrypt_chromium_value(
                        enc_bytes, key, host_key=str(host), schema_version=schema
                    )
                if (
                    not value
                    or value.startswith("<decrypt-error")
                    or value.startswith("<encrypted:")
                ) and plain_value:
                    value = str(plain_value)

                rows.append(
                    CookieRow(
                        browser=browser,
                        profile=profile_name,
                        host=str(host),
                        name=str(name),
                        value=str(value),
                        path=str(path),
                        expires_utc=int(expires_utc or 0),
                        is_secure=int(secure or 0),
                        is_httponly=int(httponly or 0),
                        same_site=int(same_site or 0),
                        metadata={"schema": schema, "encrypted": bool(enc_bytes)},
                    )
                )
        except sqlite3.Error as exc:
            _log(f"cookies: {browser}/{profile_name}: {exc}", log)
        finally:
            if con:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
            _cleanup_copy(tmp)
    return rows


def firefox_profiles(base: Path) -> list[tuple[str, Path]]:
    profiles: list[tuple[str, Path]] = []
    ini = base / "profiles.ini"
    if not ini.is_file():
        profiles_dir = base / "Profiles"
        if profiles_dir.is_dir():
            profiles.extend(
                (p.name, p) for p in profiles_dir.iterdir() if p.is_dir()
            )
        return profiles

    name: str | None = None
    path: str | None = None
    relative = True

    def push() -> None:
        if not path:
            return
        resolved = (base / path) if relative else Path(path)
        profiles.append((name or resolved.name, resolved))

    try:
        lines = ini.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return profiles

    for line in lines:
        line = line.strip()
        if line.startswith("["):
            push()
            name, path, relative = None, None, True
            continue
        if "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key == "Name":
            name = value
        elif key == "Path":
            path = value
        elif key == "IsRelative":
            relative = value == "1"
    push()
    return profiles


def extract_firefox_cookies(
    browser: str,
    base: Path,
    log: LogFn | None = None,
) -> list[CookieRow]:
    rows: list[CookieRow] = []
    for profile_name, profile_path in firefox_profiles(base):
        cookies_db = profile_path / "cookies.sqlite"
        if not cookies_db.is_file():
            continue
        _log(f"cookies: {browser}/{profile_name}", log)
        tmp = safe_copy(cookies_db)
        if not tmp:
            continue
        con = None
        try:
            con = _connect_copy(tmp)
            if not con:
                continue
            cur = con.cursor()
            cur.execute(
                """SELECT host, name, value, path, expiry, isSecure, isHttpOnly
                   FROM moz_cookies"""
            )
            for host, name, value, path, expiry, secure, httponly in cur.fetchall():
                rows.append(
                    CookieRow(
                        browser=browser,
                        profile=profile_name,
                        host=str(host),
                        name=str(name),
                        value=str(value),
                        path=str(path),
                        expires_utc=max(0, int(expiry or 0)) * 1_000_000
                        + 11_644_473_600_000_000,
                        is_secure=int(secure or 0),
                        is_httponly=int(httponly or 0),
                        metadata={"engine": "gecko"},
                    )
                )
        except sqlite3.Error as exc:
            _log(f"cookies: {browser}/{profile_name}: {exc}", log)
        finally:
            if con:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
            _cleanup_copy(tmp)
    return rows


def extract_all_cookies(
    browsers: Iterable[str] | None = None,
    log: LogFn | None = None,
) -> tuple[list[CookieRow], list[str]]:
    wanted = set(browsers) if browsers else set(CHROMIUM_BROWSERS) | set(FIREFOX_BROWSERS)
    rows: list[CookieRow] = []
    scanned: list[str] = []

    for browser, path in CHROMIUM_BROWSERS.items():
        if selected(browser, wanted) and path.is_dir():
            scanned.append(browser)
            rows.extend(extract_chromium_cookies(browser, path, log))
    for browser, path in FIREFOX_BROWSERS.items():
        if selected(browser, wanted) and path.is_dir():
            scanned.append(browser)
            rows.extend(extract_firefox_cookies(browser, path, log))
    return rows, scanned
