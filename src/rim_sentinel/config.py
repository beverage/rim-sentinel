"""Where rim-sentinel keeps things, read once per command.

Data (state, downloads, reports, alerts) lives under one folder: RIM_SENTINEL_DATA, else
/dev/shm/rim-sentinel where /dev/shm exists, else ~/.local/share/rim-sentinel. /dev/shm is
memory, so a reboot clears it; the last version of each item is then read back from Supabase.

Settings come from the environment first, then from KEY=VALUE lines in RIM_SENTINEL_ENV
(default ~/.config/rim-sentinel/env). The Steam Web API key is STEAM_API_KEY there, or a file
named by STEAM_API_KEY_FILE. It is never printed.

Supabase (the project holding the mods schema) is SUPABASE_URL and SUPABASE_SECRET_KEY, from the
environment, the env file, or another KEY=VALUE file named by SUPABASE_ENV, so a key another
tool already keeps need not be copied. Without them nothing is sent.
"""

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def read_env_file(path):
    out = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        out[k] = v.strip().strip('"').strip("'")
    return out


@dataclass
class Config:
    data: Path
    api_key: str | None
    dotnet: str
    depotdownloader: Path
    modscan: Path
    known: Path
    canary: Path
    alert_cmd: str | None
    cap_bytes: int
    login_gap: float = 10.0
    bundle_min: float = 15.0
    archive_bytes: int = 0
    sibling_max: int = 3
    supabase_url: str | None = None
    supabase_key: str | None = None
    supabase_env: str | None = None

    @property
    def db(self):
        return self.data / "state.sqlite"


def default_data():
    if Path("/dev/shm").is_dir():
        return Path("/dev/shm/rim-sentinel")
    return Path.home() / ".local/share/rim-sentinel"


def load():
    envfile = os.environ.get("RIM_SENTINEL_ENV") or str(Path.home() / ".config/rim-sentinel/env")
    f = read_env_file(envfile)

    def get(k, d=None):
        return os.environ.get(k) or f.get(k) or d

    key = get("STEAM_API_KEY")
    keyfile = get("STEAM_API_KEY_FILE")
    if not key and keyfile and Path(keyfile).is_file():
        key = Path(keyfile).read_text(encoding="utf-8").strip() or None

    sb = read_env_file(get("SUPABASE_ENV")) if get("SUPABASE_ENV") else {}

    build = REPO / "build"
    return Config(
        data=Path(get("RIM_SENTINEL_DATA") or default_data()),
        api_key=key,
        dotnet=get("DOTNET") or shutil.which("dotnet") or str(Path.home() / ".dotnet/dotnet"),
        depotdownloader=Path(get("DEPOTDOWNLOADER") or build / "depotdownloader/DepotDownloader.dll"),
        modscan=Path(get("MODSCAN") or build / "mod-scan/mod-scan.dll"),
        known=Path(get("KNOWN") or REPO / "scanner/known.txt"),
        canary=Path(get("CANARY") or build / "canary-mod"),
        alert_cmd=get("ALERT_CMD"),
        cap_bytes=int(get("CAP_MB", "400")) * 1024 * 1024,
        login_gap=float(get("LOGIN_GAP_S", "10")),
        bundle_min=float(get("BUNDLE_MIN", "15")),
        archive_bytes=int(get("ARCHIVE_MB", "64")) * 1024 * 1024,
        sibling_max=int(get("SIBLING_MAX", "3")),
        supabase_url=get("SUPABASE_URL") or sb.get("SUPABASE_URL") or None,
        supabase_key=get("SUPABASE_SECRET_KEY") or sb.get("SUPABASE_SECRET_KEY") or None,
        supabase_env=get("SUPABASE_ENV") or None,
    )
