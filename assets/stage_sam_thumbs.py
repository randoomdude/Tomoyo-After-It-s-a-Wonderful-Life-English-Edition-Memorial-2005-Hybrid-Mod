import json
import shutil
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR
ROOT = paths.REPO_ROOT
MAP = paths.RESEARCH_DIR / "cg_gallery_map.json"
STAGE_G00 = paths.STAGE_DIR / "g00"

data = json.loads(MAP.read_text(encoding="utf-8"))
STAGE_G00.mkdir(parents=True, exist_ok=True)

for grp in data["missing_2005_groups"]:
    src = ORIG / "g00" / grp["source_sam"]
    dst = STAGE_G00 / grp["target_sam"]
    assert src.exists(), f"Missing source thumbnail: {src}"
    assert not (STEAM / "g00" / grp["target_sam"]).exists(), f"Collision in Steam\\g00: {grp['target_sam']}"
    shutil.copy2(src, dst)
    raw = dst.read_bytes()
    assert raw == src.read_bytes()
    gtype, w, h = struct.unpack_from("<BHH", raw, 0)
    assert (gtype, w, h) == (2, 120, 180), f"Unexpected thumbnail header in {dst.name}: {(gtype, w, h)}"
    print(f"Staged {grp['source_sam']} -> {grp['target_sam']} ({len(raw)} B, type={gtype}, {w}x{h})")

total_g00 = list(STAGE_G00.glob("*.g00"))
print(f"Total staged .g00 files: {len(total_g00)} (29 CGs + 12 SAM thumbnails)")
