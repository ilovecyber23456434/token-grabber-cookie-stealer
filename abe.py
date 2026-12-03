from __future__ import annotations

import base64
import ctypes
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable

try:
    from ctypes import wintypes
except (ImportError, ValueError):
    wintypes = None

from config import load_config
from crypto import app_bound_blob, decode_app_bound_blob, is_windows

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

try:
    from abe_blob import DLL_B64
except ImportError:
    DLL_B64 = ""

ABE_BROWSERS: dict[str, str] = {
    "Chrome": "chrome",
    "Edge": "edge",
    "Brave": "brave",
    "Vivaldi": "chrome",
    "Opera": "chrome",
    "Opera GX": "chrome",
}

_PROCESS_QUERY_LIMITED_INFO = 0x1000
_PROCESS_VM_OPERATION = 0x0008
_PROCESS_VM_WRITE = 0x0020
_PROCESS_CREATE_THREAD = 0x0002
_MEM_COMMIT = 0x1000
_MEM_RESERVE = 0x2000
_PAGE_READWRITE = 0x04
_WAIT_OBJECT_0 = 0x00000000
_WAIT_TIMEOUT = 0x00000102
_INFINITE = 0xFFFFFFFF

LogFn = Callable[[str], None]


def _log(message: str, log: LogFn | None) -> None:
    if log:
        log(message)


def _find_versioned_exe(root: Path, relative: str) -> Path | None:
    direct = root / relative
    if direct.is_file():
        return direct
    parent = Path(relative).parent
    name = Path(relative).name
    versions = root / parent
    if versions.is_dir():
        for child in sorted(versions.iterdir(), reverse=True):
            candidate = child / name
            if child.is_dir() and candidate.is_file():
                return candidate
    return None


def browser_executable(browser: str) -> Path | None:
    if os.name != "nt":
        names: dict[str, tuple[str, ...]] = {
            "Chrome": ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"),
            "Edge": ("microsoft-edge", "microsoft-edge-stable"),
            "Brave": ("brave-browser", "brave"),
            "Vivaldi": ("vivaldi", "vivaldi-stable"),
            "Opera": ("opera",),
            "Opera GX": ("opera-gx",),
        }
        for name in names.get(browser, ()):
            found = shutil.which(name)
            if found:
                return Path(found)
        return None

    pf = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
    pf32 = Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"))
    local = Path(os.environ.get("LOCALAPPDATA", ""))

    layouts: dict[str, tuple[tuple[Path, ...], str]] = {
        "Chrome": (
            (pf, pf32, local),
            r"Google\Chrome\Application\chrome.exe",
        ),
        "Edge": (
            (pf, pf32, local),
            r"Microsoft\Edge\Application\msedge.exe",
        ),
        "Brave": (
            (pf, pf32, local),
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ),
        "Vivaldi": (
            (pf, pf32, local),
            r"Vivaldi\Application\vivaldi.exe",
        ),
        "Opera": (
            (pf, pf32, local / "Programs"),
            r"Opera\opera.exe",
        ),
        "Opera GX": (
            (pf, pf32, local / "Programs"),
            r"Opera GX\opera_gx.exe",
        ),
    }
    if browser not in layouts:
        return None
    roots, relative = layouts[browser]
    for root in roots:
        candidate = _find_versioned_exe(root, relative)
        if candidate:
            return candidate
    return None


def _powershell_pids(exe_name: str) -> list[int]:
    if os.name != "nt":
        return []
    script = (
        "Get-CimInstance Win32_Process -Filter \"name='{0}'\" | "
        "Where-Object {{ $_.CommandLine -notmatch '--type=' }} | "
        "Select-Object -ExpandProperty ProcessId"
    ).format(exe_name)
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
        return [int(line) for line in res.stdout.split() if line.isdigit()]
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def browser_host_process(
    browser: str,
    start_timeout: float = 3.0,
    log: LogFn | None = None,
) -> tuple[int | None, subprocess.Popen | None]:
    exe = browser_executable(browser)
    if not exe:
        _log(f"abe: {browser} executable not found", log)
        return None, None

    pids = _powershell_pids(exe.name)
    if pids:
        return pids[0], None

    _log(f"abe: starting temporary {browser} host", log)
    try:
        proc = subprocess.Popen(
            [
                str(exe),
                "--no-first-run",
                "--no-default-browser-check",
                "--headless=new",
                "--disable-notifications",
                "--disable-popup-blocking",
                "--disable-extensions",
                "--disable-features=Translate,MediaRouter,Notifications",
                "--window-position=-32000,-32000",
                "--window-size=1,1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
    except OSError as exc:
        _log(f"abe: cannot start browser: {exc}", log)
        return None, None

    deadline = time.time() + max(start_timeout, 0.5)
    while time.time() < deadline:
        pids = _powershell_pids(exe.name)
        if pids:
            return pids[0], proc
        if proc.poll() is not None:
            break
        time.sleep(0.25)
    return None, proc


def spawn_dedicated_host(
    browser: str,
    timeout: float = 3.0,
    log: LogFn | None = None,
) -> tuple[int | None, subprocess.Popen | None, Path | None]:
    exe = browser_executable(browser)
    if not exe:
        return None, None, None
    profile = Path(tempfile.mkdtemp(prefix="grbtkn_host_"))
    try:
        proc = subprocess.Popen(
            [
                str(exe),
                f"--user-data-dir={profile}",
                "--no-first-run",
                "--no-default-browser-check",
                "--headless=new",
                "--disable-notifications",
                "--disable-popup-blocking",
                "--disable-extensions",
                "--disable-features=Translate,MediaRouter,Notifications",
                "--window-position=-32000,-32000",
                "--window-size=1,1",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
    except OSError as exc:
        _log(f"abe: dedicated host failed: {exc}", log)
        try:
            profile.rmdir()
        except OSError:
            pass
        return None, None, None

    deadline = time.time() + max(timeout, 0.5)
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    if proc.poll() is not None:
        return None, proc, profile
    _log(f"abe: dedicated {browser} host pid {proc.pid}", log)
    return proc.pid, proc, profile


def abe_helper_dll() -> Path | None:
    if not DLL_B64 or not is_windows():
        return None
    raw = base64.b64decode(DLL_B64, validate=False)
    if len(raw) < 1024:
        return None
    path = Path(tempfile.gettempdir()) / f"grbtkn_abe_helper_{os.getpid()}.dll"
    try:
        path.write_bytes(raw)
        return path
    except OSError:
        return None


def inject_dll(pid: int, dll_path: Path, log: LogFn | None = None) -> bool:
    if not is_windows():
        return False
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.VirtualAllocEx.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD
    ]
    k32.VirtualAllocEx.restype = wintypes.LPVOID
    k32.WriteProcessMemory.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, wintypes.LPVOID, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    k32.WriteProcessMemory.restype = wintypes.BOOL
    k32.CreateRemoteThread.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.LPVOID,
        wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    k32.CreateRemoteThread.restype = wintypes.HANDLE
    k32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeThread.restype = wintypes.BOOL
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    k32.GetModuleHandleW.restype = wintypes.HMODULE
    k32.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
    k32.GetProcAddress.restype = wintypes.LPVOID
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    access = (
        _PROCESS_QUERY_LIMITED_INFO | _PROCESS_VM_OPERATION
        | _PROCESS_VM_WRITE | _PROCESS_CREATE_THREAD
    )
    ctypes.set_last_error(0)
    handle = k32.OpenProcess(access, False, pid)
    if not handle:
        _log(f"abe: OpenProcess({pid}) failed: {ctypes.get_last_error()}", log)
        return False

    thread = None
    try:
        path_buf = ctypes.create_unicode_buffer(str(dll_path))
        size = ctypes.sizeof(path_buf)
        address = k32.VirtualAllocEx(
            handle, None, size, _MEM_COMMIT | _MEM_RESERVE, _PAGE_READWRITE
        )
        if not address:
            _log("abe: VirtualAllocEx failed", log)
            return False
        written = ctypes.c_size_t()
        if not k32.WriteProcessMemory(handle, address, ctypes.byref(path_buf), size, ctypes.byref(written)):
            _log("abe: WriteProcessMemory failed", log)
            return False

        kernel32 = k32.GetModuleHandleW("kernel32.dll")
        load_library = k32.GetProcAddress(kernel32, b"LoadLibraryW")
        if not load_library:
            _log("abe: LoadLibraryW not found", log)
            return False

        thread = k32.CreateRemoteThread(
            handle, None, 0, ctypes.c_void_p(load_library), address, 0, None
        )
        if not thread:
            _log("abe: CreateRemoteThread failed", log)
            return False

        wait = k32.WaitForSingleObject(thread, 15000)
        if wait == _WAIT_TIMEOUT:
            _log("abe: LoadLibraryW thread timed out", log)
            return False
        module = wintypes.DWORD()
        if not k32.GetExitCodeThread(thread, ctypes.byref(module)) or module.value == 0:
            _log("abe: LoadLibraryW returned NULL", log)
            return False
        _log(f"abe: injected into pid {pid}", log)
        return True
    finally:
        if thread:
            k32.CloseHandle(thread)
        k32.CloseHandle(handle)


def _terminate(proc: subprocess.Popen | None) -> None:
    if not proc or proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
                creationflags=_CREATE_NO_WINDOW,
            )
            return
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except (OSError, subprocess.SubprocessError):
        try:
            proc.kill()
        except OSError:
            pass


_KEY_CACHE: dict[str, bytes] = {}


def _try_host(
    browser: str,
    blob_b64: str,
    helper: Path,
    pid: int,
    work: Path,
    request_path: Path,
    timeout: float,
    log: LogFn | None,
) -> bytes | None:
    result_path = work / "key.txt"
    try:
        result_path.unlink(missing_ok=True)
    except OSError:
        pass

    try:
        request_path.write_text(
            f"browser={ABE_BROWSERS[browser]}\nappbound={blob_b64}\nout={result_path}\n",
            encoding="utf-8",
        )
        if not inject_dll(pid, helper, log):
            return None

        deadline = time.time() + timeout
        while not result_path.is_file() and time.time() < deadline:
            time.sleep(0.1)
        if not result_path.is_file():
            _log(f"abe: pid {pid} did not answer within {timeout:g}s", log)
            return None

        text = result_path.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("KEY "):
            key = bytes.fromhex(text[4:].strip())
            if len(key) == 32:
                return key
            _log(f"abe: pid {pid} unexpected key length {len(key)}", log)
        else:
            _log(f"abe: pid {pid} helper error: {text[:200]}", log)
        return None
    except (OSError, ValueError) as exc:
        _log(f"abe: pid {pid}: {type(exc).__name__}: {exc}", log)
        return None


def recover_app_bound_key(
    browser: str,
    user_data: Path,
    log: LogFn | None = None,
) -> bytes | None:
    if browser not in ABE_BROWSERS or not is_windows():
        return None

    cache_key = f"{browser}|{str(user_data).lower()}"
    if cache_key in _KEY_CACHE:
        _log(f"abe: using cached {browser} key", log)
        return _KEY_CACHE[cache_key]

    local_state = user_data / "Local State"
    blob_b64 = app_bound_blob(local_state)
    if not blob_b64 or decode_app_bound_blob(blob_b64) is None:
        _log(f"abe: no app-bound blob for {browser}", log)
        return None

    helper = abe_helper_dll()
    if not helper:
        _log("abe: embedded helper unavailable", log)
        return None

    cfg = load_config()
    timeout = float(cfg.get("abe_timeout_seconds", 25))
    start_timeout = float(cfg.get("browser_start_timeout_seconds", 3))
    work = Path(tempfile.mkdtemp(prefix="grbtkn_abe_"))
    request_path = Path(tempfile.gettempdir()) / "grbtkn_abe_request.txt"
    spawned: subprocess.Popen | None = None
    host_profile: Path | None = None
    key: bytes | None = None

    try:
        pid, spawned, host_profile = spawn_dedicated_host(browser, start_timeout, log)
        if pid:
            key = _try_host(browser, blob_b64, helper, pid, work, request_path, timeout, log)

        if not key:
            exe = browser_executable(browser)
            pids = _powershell_pids(exe.name) if exe else []
            _log(f"abe: fallback to host pids {pids}", log)
            for existing in pids:
                if existing == pid:
                    continue
                key = _try_host(
                    browser, blob_b64, helper, existing, work, request_path, timeout, log
                )
                if key:
                    break

        if key:
            _KEY_CACHE[cache_key] = key
            _log(f"abe: recovered {browser} app-bound key", log)
        else:
            _log(f"abe: no working host for {browser}", log)
        return key
    finally:
        _terminate(spawned)
        if host_profile:
            shutil.rmtree(host_profile, ignore_errors=True)
        for path in (request_path, work / "key.txt"):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            helper.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            work.rmdir()
        except OSError:
            pass
