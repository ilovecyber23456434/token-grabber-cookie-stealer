# grbtkn

`grbtkn` is a Windows/Linux toolkit for collecting local Discord session data and browser artifacts, with dedicated support for both **standard Discord** clients and **Discord Phoenix**.

It includes:
- a **builder** (`main.py`) that generates a Windows `.exe` or a Linux `.sh` payload;
- a **local scanner** (`scan_all.py`) for inspecting extracted tokens/cookies on the current machine;
- a reusable extraction core used by both the builder and the scanner.

## Features

- **Standard Discord desktop token extraction**
  - Scans Chromium-style LevelDB storage used by Discord Desktop, Canary, PTB, Development, Lightcord, and common Linux Flatpak/Snap locations.
  - Handles encrypted token blobs and plaintext token patterns.

- **Discord Phoenix support**
  - Reads Phoenix session tokens from the OS credential store instead of Chromium LevelDB.
  - Windows: Credential Manager targets like `<user_id>:token.com.discord.libdiscord.storage` and `multi:<user_id>:token.com.discord.libdiscord.storage`.
  - macOS: Keychain lookup via `security`.
  - Linux: Secret Service lookup via `secret-tool`.
  - Resolves Phoenix account labels from `accounts.json` / `session.json` when available.
  - Prefers the `single` credential over `multi`, matching Phoenix bridge behavior.

- **Browser Discord token scan**
  - Scans supported browsers for Discord tokens.

- **Cookie extraction**
  - Extracts browser cookies and writes structured outputs.

- **Web session recovery (CDP)**
  - Optional Chromium CDP flow to recover a Discord web session token.

- **Build targets**
  - Windows: PyInstaller-built `client.exe`.
  - Linux: self-contained `client.sh` zipapp launcher with dependency bootstrap.

## Supported Platforms

| Area | Windows | Linux | macOS |
|---|:---:|:---:|:---:|
| Standard Discord desktop scan | Yes | Yes | Partial/paths may vary |
| Discord Phoenix credential scan | Yes | Yes | Yes |
| Browser token/cookie scan | Yes | Yes | Depends on browser/profile paths |
| Builder `.exe` output | Yes (build on Windows) | No | No |
| Builder `.sh` output | Yes | Yes | Yes |

## Requirements

- Python **3.10+**
- Dependencies from `requirements.txt`

Install dependencies manually:

```bash
python -m pip install -r requirements.txt
```

## Quick Setup

### Windows

Run:

```bat
setup.bat
```

`setup.bat` will:
1. detect Python 3.10+;
2. upgrade `pip` (best effort);
3. install `requirements.txt`;
4. launch `main.py`.

### Linux

Run:

```bash
chmod +x setup.sh
./setup.sh
```

`setup.sh` will:
1. detect Python 3.10+;
2. create `.venv` if needed;
3. install `requirements.txt` inside `.venv`;
4. launch `main.py`.

## Build

The builder is interactive.

```bash
python main.py
```

It will prompt for:
1. **Discord webhook** — validated with a GET request before building.
2. **Target**:
   - `1` Windows (`.exe`)
   - `2` Linux (`.sh`)

### Windows Build

- Must be run on Windows.
- Produces: `build/client.exe`
- Uses PyInstaller and bundles the required modules, including `phoenix`.

### Linux Build

- Produces: `build/client.sh`
- The generated launcher embeds a Python zipapp payload.
- On first run, it creates a private venv under `${XDG_DATA_HOME:-~/.local/share}/grbtkn/venv` if dependencies are missing and installs:
  - `requests`
  - `pycryptodome`
  - `websocket-client`

## Local Scanner

`scan_all.py` runs the extraction locally and prints/saves results.

```bash
python scan_all.py
```

Useful options:

```bash
python scan_all.py --no-cookies --no-browser-tokens --no-web-token --no-save
python scan_all.py --cookies-summary
python scan_all.py --output ./output
python scan_all.py --verbose
```

| Option | Description |
|---|---|
| `--no-local-tokens` | Skip Discord desktop + Phoenix scan |
| `--no-browser-tokens` | Skip browser token scan |
| `--no-cookies` | Skip cookie extraction |
| `--no-web-token` | Skip CDP web session recovery |
| `--wait N` | Seconds to wait before CDP injection (default: 10) |
| `--cookies-summary` | Do not print every cookie row |
| `--no-save` | Console only, no output files |
| `--output`, `-o` | Output directory (default: `./output`) |
| `--verbose`, `-v` | Debug scan messages |

## Output Files

When saving is enabled, `scan_all.py` writes to the output directory:

- `discord_tokens.json` — all local + browser Discord tokens.
- `browser_tokens.json` — browser Discord tokens only.
- `cookies.json` — extracted cookies.
- `dump_all.txt` — plain-text dump.

## Project Layout

```text
.
├── main.py               # Builder (Windows .exe / Linux .sh)
├── scan_all.py           # Local scanner CLI
├── client_template.py    # Generated client runtime template
├── discord.py            # Standard Discord + Phoenix token extraction
├── phoenix.py            # Discord Phoenix credential-store extraction
├── browsers.py           # Browser cookie extraction
├── browser_tokens.py     # Browser Discord token scan
├── web_token.py          # CDP web token recovery
├── crypto.py             # Chromium/DPAPI crypto helpers
├── config.py             # Config loading
├── models.py             # Dataclasses
├── setup.bat             # Windows setup
├── setup.sh              # Linux setup
└── requirements.txt      # Python dependencies
```

## Discord Phoenix Notes

Discord Phoenix stores session tokens in the OS credential store. The Phoenix extractor:

- enumerates Windows Credential Manager entries and falls back to direct `CredReadW` lookups;
- decodes UTF-16LE/UTF-16BE/UTF-8 credential blobs safely;
- validates token shape before accepting it;
- deduplicates `single` and `multi` credentials per account;
- trusts Phoenix-validated credentials instead of re-filtering them through the generic Discord token checker.

## Security / Operational Notes

- Tokens and cookies are sensitive credentials. Handle output files carefully.
- Do not commit generated `build/`, `output/`, or captured dumps.
- The Windows `.exe` target must be built on Windows.
- Real Discord/Phoenix validation depends on the target machine having those clients installed and logged in.
