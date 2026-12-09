import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR
SCENE_MAP = paths.RESEARCH_DIR / "scene_map.json"
STAGE_G00 = paths.STAGE_DIR / "g00"

data = json.loads(SCENE_MAP.read_text(encoding="utf-8"))

def steam_or_staged_exists(folder: str, stem: str) -> bool:
    sdir = STEAM / folder
    for p in sdir.iterdir():
        if p.stem.lower() == stem.lower():
            return True
    if folder == "g00":
        for p in STAGE_G00.iterdir():
            if p.stem.lower() == stem.lower():
                return True
    return False

missing = []
for sc, blocks in data["scripts"].items():
    for blk in blocks:
        for cg in blk["old_cgs"]:
            if not steam_or_staged_exists("g00", cg):
                missing.append((sc, "g00", cg))
        for wav in blk["old_wavs"]:
            if not steam_or_staged_exists("wav", wav):
                missing.append((sc, "wav", wav))
        for bgm in blk["old_bgms"]:
            if not steam_or_staged_exists("bgm", bgm):
                # BGM names in RealLive can be mapped via Gameexe.ini #BGM.xxx
                missing.append((sc, "bgm_raw", bgm))

print("Missing assets check:", missing)
