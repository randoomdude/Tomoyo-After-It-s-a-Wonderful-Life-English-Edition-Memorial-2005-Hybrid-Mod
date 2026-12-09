"""Shared repository and game-path resolution for Tomoyo After Hybrid Mod tools.

Override defaults via environment variables:
  - TOMOYO_STEAM_DIR : Path to unpatched Steam English Edition folder
  - TOMOYO_2005_DIR  : Path to 2005 PC release (with Doki English patch)
  - TOMOYO_STAGE_DIR : Output staging directory (default: <repo>/stage)
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent
RESEARCH_DIR = REPO_ROOT / "research"
ASSETS_DIR = REPO_ROOT / "assets"
SCRIPTER_DIR = REPO_ROOT / "scripter"
VERIFY_DIR = REPO_ROOT / "verify"
INSTALLER_DIR = REPO_ROOT / "installer"
STAGE_DIR = Path(os.environ.get("TOMOYO_STAGE_DIR", str(REPO_ROOT / "stage")))

GAME_FOLDER_NAME = "Tomoyo After ~It's a Wonderful Life~ English Edition"
FALLBACK_STEAM_DIR = Path(r"C:\Program Files (x86)\Steam\steamapps\common") / GAME_FOLDER_NAME


def find_steam_dir() -> Path:
    """Resolve the Steam Tomoyo After directory via env var, Steam registry/VDF, or defaults."""
    env_val = os.environ.get("TOMOYO_STEAM_DIR", "").strip().strip('"')
    if env_val:
        return Path(env_val)

    candidates: List[Path] = []
    if os.name == "nt":
        try:
            import winreg

            reg_locations = [
                (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
            ]
            for hive, subkey, val_name in reg_locations:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        steam_root_str, _ = winreg.QueryValueEx(key, val_name)
                except OSError:
                    continue
                if not steam_root_str:
                    continue
                steam_root = Path(steam_root_str)
                candidates.append(steam_root / "steamapps" / "common" / GAME_FOLDER_NAME)
                vdf_path = steam_root / "steamapps" / "libraryfolders.vdf"
                if vdf_path.is_file():
                    try:
                        vdf_text = vdf_path.read_text(encoding="utf-8", errors="ignore")
                        for m in re.finditer(r'"path"\s+"([^"]+)"', vdf_text):
                            lib_path = Path(m.group(1).replace("\\\\", "\\"))
                            candidates.append(lib_path / "steamapps" / "common" / GAME_FOLDER_NAME)
                    except OSError:
                        pass
        except ImportError:
            pass

    for drv in ("C:", "D:", "E:", "F:"):
        candidates.append(Path(drv + r"\Program Files (x86)\Steam\steamapps\common") / GAME_FOLDER_NAME)
        candidates.append(Path(drv + r"\SteamLibrary\steamapps\common") / GAME_FOLDER_NAME)

    seen = set()
    for cand in candidates:
        key = str(cand).lower()
        if key in seen:
            continue
        seen.add(key)
        if cand.is_dir() and (cand / "RealLiveEn.exe").is_file():
            return cand

    return FALLBACK_STEAM_DIR


STEAM_DIR = find_steam_dir()
PC2005_DIR = Path(os.environ.get("TOMOYO_2005_DIR", r"C:\Games\Tomoyo After").strip().strip('"'))


def vanilla_steam_file(rel: str | Path, steam_dir: Path | None = None) -> Path:
    """Return untouched vanilla Steam file from _vanilla_backup if present, else live Steam."""
    base = Path(steam_dir) if steam_dir is not None else STEAM_DIR
    backup = base / "_vanilla_backup" / rel
    if backup.exists():
        return backup
    return base / rel
