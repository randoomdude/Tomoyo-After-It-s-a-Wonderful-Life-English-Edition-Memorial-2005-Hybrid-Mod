# Tomoyo After ~ It's a Wonderful Life~ — Memorial + 2005 Hybrid Mod

An open-source RealLive (`v10002`) bytecode toolchain, asset merger, independent verifier, and portable installer that combines the **Steam English Edition** (*Memorial Edition* base) with the **2005 18+ PC release** (+ Doki English patch).

> **Note:** No copyrighted game assets (`Seen.txt`, `.g00`, `.nwk`, `mode.cgm`) are included in this repository. You must supply your own legal copies of the Steam *English Edition* and the 2005 PC release (with the Doki English patch applied).

## What the Mod Produces

- **Memorial Canon stays primary:** Keeps 100% of Steam's official English translation, full protagonist voice acting (Tomoya), expanded Memorial scenes, and revised ending intact.
- **In-story choice prompts at all 7 divergence points** (`SEEN0628`–`SEEN0702`, `SEEN0814` after *Pursue her*, and `SEEN5007`):
  1. `Memorial Canon (Voiced)` — plays only Steam's voiced Memorial scene.
  2. `Memorial Canon + 2005 Extra Scene` — plays Steam's voiced Memorial scene first, then cleanly transitions into the 2005 extra scene before rejoining.
  3. `2005 Extra Scene Instead` — jumps straight to the 2005 extra scene and rejoins afterward.
- **Native `RealLiveEn.exe` bytecode:** Strips all `rlBabel.dll` wrappers from the 2005 Doki script and re-emits native Steam proportional text, speaker tags, choices, and recalculated jump/entrypoint/`kidoku` offsets.
- **Restored CGs & non-destructive voices:** Copies the 29 missing 800×600 `.g00` event CGs and merges 493 sorted 2005 voice clips into 8 `.nwk` banks at unused IDs (`80000 + local_id`), leaving all vanilla voice lines untouched.
- **Expanded CG Gallery (Phase 2A):** Extends `dat/mode.cgm` from 69 to 98 entries (`0..68` vanilla flags preserved, `69..97` for the 29 restored CGs) and updates `SEEN9033` to 3 pages (20 / 20 / 8 slots) with 12 staged thumbnails (`S_CGM_SAM36..47.g00`). *(The 2005 Scene Replay menu `SEEN5011` is intentionally omitted.)*

## Repository Structure

| Path | Purpose |
| --- | --- |
| `paths.py` | Shared path resolver (`TOMOYO_STEAM_DIR`, `TOMOYO_2005_DIR`, `TOMOYO_STAGE_DIR`, Steam registry/VDF auto-detection) |
| `build_all.py` | End-to-end CLI builder & optional verifier producing `./stage` |
| `research/` | RealLive `v10002` disassembler (`disasm.py`), `bytecode_spec.md`, `scene_map.json`, `cg_gallery_map.json`, `gallery_spec.md` |
| `assets/` | `.nwk` voice bank merger (`build_koe.py`), thumbnail stager (`stage_sam_thumbs.py`), `voice_id_map.json`, and asset checks |
| `scripter/` | RealLive `v10002` bytecode parser/relocator/packer (`rl_tool.py`), Phase 1 builder (`build_hybrid_seen.py`), Phase 2A gallery builder (`build_phase2a_gallery.py`) |
| `verify/` | Completely independent bytecode/archive/asset verifier (`rl_parser.py`, `validate_mod.py`, `validate_phase2a.py`) |
| `installer/` | Portable `apply_patch.ps1`, `restore_vanilla.ps1`, double-clickable `.bat` wrappers, and end-user `README.txt` |

## Building from Source

Requires **Python 3.10+** on Windows (with standard library only) and an **unpatched** Steam *English Edition* install plus your **2005 PC (+ Doki EN)** folder.

```powershell
python build_all.py --steam-dir "C:\Path\To\Tomoyo After ~It's a Wonderful Life~ English Edition" --pc2005-dir "C:\Path\To\2005 Tomoyo After" --verify
```

- `--steam-dir` is optional if Steam can be auto-detected from the Windows registry / `libraryfolders.vdf`.
- `--skip-gallery` builds only the Phase 1 story integration without touching `mode.cgm` or `SEEN9033`.
- `--verify` runs the independent Phase 1 + Phase 2A verification suites against `./stage`.

## Installing & Uninstalling the Built Mod

1. Close `RealLiveEn.exe` if running.
2. Open the generated `stage/` folder and double-click **`Install_Patch.bat`** (auto-detects Steam, backs up overwritten files to `_vanilla_backup/`, and records added files in `manifest.json`).
3. To revert cleanly to vanilla, close the game and double-click **`Uninstall_Restore_Vanilla.bat`** (or use Steam's *Verify integrity of game files*).

## Customizing & Re-Verifying

- **Choice wording, transition behavior, or text edits:** Edit `scripter/build_hybrid_seen.py` (or `scripter/rl_tool.py` for low-level RealLive opcodes).
- **CG Gallery layout or slots:** Edit `scripter/build_phase2a_gallery.py` and `research/cg_gallery_map.json`.
- **Re-verify after any edit:**
  ```powershell
  python verify/validate_mod.py
  python verify/validate_phase2a.py
  ```
