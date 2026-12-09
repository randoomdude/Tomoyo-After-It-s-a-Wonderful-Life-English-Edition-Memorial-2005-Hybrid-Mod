"""End-to-end build pipeline for Tomoyo After Memorial + 2005 Hybrid Mod.

Reads copyrighted game inputs from the user's local Steam English Edition
and 2005 PC (+ Doki English patch) directories and generates a ready-to-install
mod package inside --stage-dir (default: ./stage).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import paths

EVENT_CGS_29 = [
    "CG17A.g00", "CG17B.g00", "CG18.g00",
    "HCG01.g00", "HCG01Y.g00",
    "HCG03A.g00", "HCG03B.g00",
    "HCG04A.g00", "HCG04B.g00", "HCG04C.g00", "HCG04D.g00", "HCG04E.g00",
    "HCG05A.g00", "HCG05B.g00", "HCG05C.g00",
    "HCG06A.g00", "HCG06B.g00",
    "HCG07.g00",
    "HCG08A.g00", "HCG08B.g00",
    "HCG09A.g00", "HCG09B.g00", "HCG09C.g00",
    "HCG10A.g00", "HCG10B.g00",
    "HCG11A.g00", "HCG11B.g00", "HCG11C.g00", "HCG11D.g00",
]


def run_step(desc: str, script: Path, env: dict[str, str]) -> None:
    print(f"\n==> {desc}: {script.relative_to(paths.REPO_ROOT)}")
    res = subprocess.run([sys.executable, str(script)], env=env, cwd=str(paths.REPO_ROOT))
    if res.returncode != 0:
        raise SystemExit(f"Step failed ({res.returncode}): {script}")


def stage_event_cgs(pc2005_dir: Path, stage_dir: Path) -> None:
    src_g00 = pc2005_dir / "g00"
    dst_g00 = stage_dir / "g00"
    dst_g00.mkdir(parents=True, exist_ok=True)
    by_lower = {p.name.lower(): p for p in src_g00.iterdir() if p.is_file()}
    for name in EVENT_CGS_29:
        src = by_lower.get(name.lower())
        if src is None:
            raise FileNotFoundError(f"Missing 2005 CG asset: {src_g00 / name}")
        shutil.copy2(src, dst_g00 / name)
    print(f"Staged {len(EVENT_CGS_29)} event .g00 CGs into {dst_g00}")


def stage_sam_thumbs_patched_steam(steam_dir: Path, pc2005_dir: Path, stage_dir: Path) -> None:
    """Stage 12 CG Gallery thumbnails when Steam already has _vanilla_backup (skipping self-collision)."""
    data = json.loads((paths.RESEARCH_DIR / "cg_gallery_map.json").read_text(encoding="utf-8"))
    dst_g00 = stage_dir / "g00"
    dst_g00.mkdir(parents=True, exist_ok=True)
    for grp in data["missing_2005_groups"]:
        src = pc2005_dir / "g00" / grp["source_sam"]
        dst = dst_g00 / grp["target_sam"]
        assert src.exists(), f"Missing source thumbnail: {src}"
        assert not (steam_dir / "_vanilla_backup" / "g00" / grp["target_sam"]).exists(), (
            f"Vanilla Steam collision in _vanilla_backup\\g00: {grp['target_sam']}"
        )
        shutil.copy2(src, dst)
        raw = dst.read_bytes()
        gtype, w, h = struct.unpack_from("<BHH", raw, 0)
        assert (gtype, w, h) == (2, 120, 180), f"Unexpected thumbnail header in {dst.name}: {(gtype, w, h)}"
    total_g00 = list(dst_g00.glob("*.g00"))
    print(f"Staged 12 SAM thumbnails into {dst_g00} (total .g00 files: {len(total_g00)})")


def stage_installer(stage_dir: Path) -> None:
    for item in paths.INSTALLER_DIR.iterdir():
        if item.is_file():
            shutil.copy2(item, stage_dir / item.name)
    print(f"Copied portable installer files into {stage_dir}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Tomoyo After Memorial + 2005 Hybrid Mod.")
    ap.add_argument("--steam-dir", type=Path, default=paths.STEAM_DIR,
                    help="Path to Steam English Edition folder (reads _vanilla_backup automatically if present)")
    ap.add_argument("--pc2005-dir", type=Path, default=paths.PC2005_DIR,
                    help="Path to 2005 PC release (+ Doki English patch) folder")
    ap.add_argument("--stage-dir", type=Path, default=paths.STAGE_DIR,
                    help="Output directory for built mod files (default: ./stage)")
    ap.add_argument("--skip-gallery", action="store_true",
                    help="Skip Phase 2A CG Gallery (mode.cgm + SEEN9033 + thumbnails)")
    ap.add_argument("--verify", action="store_true",
                    help="Run independent verification suite after building")
    args = ap.parse_args()

    steam_dir = args.steam_dir.resolve()
    pc2005_dir = args.pc2005_dir.resolve()
    stage_dir = args.stage_dir.resolve()

    vanilla_seen = paths.vanilla_steam_file("Seen.txt", steam_dir)
    if not (steam_dir / "RealLiveEn.exe").is_file() or not vanilla_seen.is_file():
        raise SystemExit(f"Invalid Steam game directory (missing RealLiveEn.exe or Seen.txt): {steam_dir}")
    if (steam_dir / "_vanilla_backup").exists():
        print(f"Detected _vanilla_backup in {steam_dir}; reading untouched vanilla Steam inputs from backup.")
    if not (pc2005_dir / "Seen.txt").is_file() or not (pc2005_dir / "g00").is_dir():
        raise SystemExit(f"Invalid 2005 PC directory (missing Seen.txt or g00/): {pc2005_dir}")

    stage_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TOMOYO_STEAM_DIR"] = str(steam_dir)
    env["TOMOYO_2005_DIR"] = str(pc2005_dir)
    env["TOMOYO_STAGE_DIR"] = str(stage_dir)

    stage_event_cgs(pc2005_dir, stage_dir)
    stage_installer(stage_dir)
    run_step("Merge 2005 voice clips into .nwk banks", paths.ASSETS_DIR / "build_koe.py", env)
    run_step("Build Phase 1 hybrid Seen.txt", paths.SCRIPTER_DIR / "build_hybrid_seen.py", env)

    if not args.skip_gallery:
        if (steam_dir / "_vanilla_backup").exists():
            print("\n==> Stage 12 CG Gallery thumbnails (backup-aware)")
            stage_sam_thumbs_patched_steam(steam_dir, pc2005_dir, stage_dir)
        else:
            run_step("Stage 12 CG Gallery thumbnails", paths.ASSETS_DIR / "stage_sam_thumbs.py", env)
        run_step("Build Phase 2A CG Gallery (mode.cgm + SEEN9033)", paths.SCRIPTER_DIR / "build_phase2a_gallery.py", env)

    if args.verify:
        run_step("Run Phase 1 independent verifier", paths.VERIFY_DIR / "validate_mod.py", env)
        if not args.skip_gallery:
            run_step("Run Phase 2A CG Gallery verifier", paths.VERIFY_DIR / "validate_phase2a.py", env)

    print(f"\nBuild complete! Ready-to-install mod staged at: {stage_dir}")
    print("Run Install_Patch.bat inside that folder (with the game closed) to apply to Steam.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
